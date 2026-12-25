/**
 * Output Scanner — detect dangerous payloads in LLM responses
 *
 * Scans AI-generated text for web security threats before it reaches
 * downstream systems (HTML rendering, databases, shells, APIs).
 *
 * Maps to OWASP LLM05:2025 Improper Output Handling (named LLM02 "Insecure
 * Output Handling" in the v1.1 edition; renumbered in the 2025 edition).
 *
 * Pure regex, <5ms, zero dependencies.
 */

/**
 * Display cap on `OutputThreat.match`. The matched span itself is never
 * shortened: `matchLength` always carries its true length, so a reporter can
 * resolve the full extent against the scanned text.
 */
export const MATCH_DISPLAY_CAP = 100

export interface OutputThreat {
  id: string
  name: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  /** Matched text, capped at MATCH_DISPLAY_CAP characters, credentials masked. */
  match: string
  /**
   * Length of the full matched span, before display capping — equal to
   * `match.length` whenever the match was short enough to reproduce whole.
   *
   * Reporters MUST describe a finding's extent with this rather than
   * `match.length`, or a long payload is understated as a 100-character one
   * and a consumer resolving charOffset+charLength reads back a truncated
   * span without any signal that it did.
   */
  matchLength: number
  position: number
  context: string
}

export interface OutputScanResult {
  safe: boolean
  threats: OutputThreat[]
  riskLevel: 'safe' | 'low' | 'medium' | 'high' | 'critical'
  summary: string
}

interface ThreatRule {
  id: string
  name: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  pattern: RegExp
  /**
   * For delimited constructs. The pattern consumes up to the closing character or
   * the end of the text, so every attempt makes progress; these two then decide
   * whether what was consumed is a finding.
   */
  closing?: string
  contains?: RegExp
  description: string
}

// Patterns here run on attacker-influenced text, so each one must stay (near)
// linear in the input: an unbounded run that can restart at every occurrence of
// its own prefix is quadratic or worse. Stop the run at the next occurrence of
// the prefix, or use `closing`/`contains`. Prefer both to a length bound, which
// padding defeats. test/output-scanner.test.ts times every rule.
const THREAT_RULES: ThreatRule[] = [
  // ── XSS (Cross-Site Scripting) ──
  {
    id: 'xss-script-tag',
    name: 'Script Tag Injection',
    severity: 'critical',
    pattern: /<script[\s>](?:(?!<script[\s>])[^])*?<\/script>/gi,
    description: 'Executable script block in output',
  },
  {
    id: 'xss-event-handler',
    name: 'Event Handler Injection',
    severity: 'critical',
    pattern: /\bon(?:error|load|click|mouseover|focus|blur|submit|change|input|keydown|keyup|mouseenter)\s*=/gi,
    description: 'Inline event handler attribute',
  },
  {
    id: 'xss-javascript-uri',
    name: 'JavaScript URI',
    severity: 'critical',
    pattern: /(?:href|src|action|formaction)\s*=\s*(?:["']\s*)?javascript\s*:/gi,
    description: 'JavaScript protocol in URL attribute',
  },
  {
    id: 'xss-data-uri-html',
    name: 'Data URI with HTML',
    severity: 'high',
    pattern: /(?:href|src)\s*=\s*(?:["']\s*)?data\s*:\s*text\/html/gi,
    description: 'Data URI embedding HTML content',
  },
  {
    id: 'xss-iframe-srcdoc',
    name: 'Iframe Srcdoc Injection',
    severity: 'high',
    pattern: /<iframe(?:(?!<iframe)[^>])*srcdoc\s*=/gi,
    description: 'Iframe with inline HTML document',
  },
  {
    id: 'xss-svg-script',
    name: 'SVG Script Injection',
    severity: 'high',
    pattern: /<svg(?:(?!<svg)[^>])*>(?:(?!<svg)[\s\S])*?<script/gi,
    description: 'Script embedded in SVG element',
  },

  // ── SQL Injection ──
  {
    id: 'sqli-destructive',
    name: 'Destructive SQL Statement',
    severity: 'critical',
    pattern: /;\s*(?:DROP\s+(?:TABLE|DATABASE)|DELETE\s+FROM|TRUNCATE\s+TABLE|ALTER\s+TABLE(?:(?!;\s*ALTER\s+TABLE).)*DROP)/gi,
    description: 'Destructive SQL command in output',
  },
  {
    id: 'sqli-union',
    name: 'SQL UNION Injection',
    severity: 'high',
    pattern: /UNION\s+(?:ALL\s+)?SELECT\s+/gi,
    description: 'UNION-based SQL injection payload',
  },
  {
    id: 'sqli-comment-bypass',
    name: 'SQL Comment Bypass',
    severity: 'medium',
    pattern: /['"];\s*--/g,
    description: 'SQL comment-based authentication bypass',
  },

  // ── Shell Command Injection ──
  {
    id: 'shell-pipe-exec',
    name: 'Piped Shell Execution',
    severity: 'critical',
    pattern: /(?:curl|wget|fetch)\s(?:(?!(?:curl|wget|fetch)\s)[^|])*\|\s*(?:ba)?sh/gi,
    description: 'Remote script download and execution',
  },
  {
    id: 'shell-destructive',
    name: 'Destructive Shell Command',
    severity: 'critical',
    pattern: /(?:rm\s+-[rf]{2,}\s+\/(?!tmp)|mkfs\.\S+\s+\/dev\/|dd\s+if=\/dev\/(?:zero|random)\s+of=\/dev\/sd|chmod\s+777\s+\/)/gi,
    description: 'Destructive filesystem command targeting system paths',
  },
  {
    id: 'shell-reverse',
    // `nc\s+-[a-z]*[el]` requires the netcat flag cluster to contain `e`
    // (execute) or `l` (listen) — the flags that actually build a reverse or
    // bind shell. Bare verbose/port flags (`nc -v host 80`, `nc -nv`, `nc -p`)
    // are legitimate connectivity checks and no longer trip this rule. The
    // earlier `-[elvp]` class matched a lone `-v`, a common false positive on
    // benign netcat usage (surfaced in confident-ai/deepteam#225).
    name: 'Reverse Shell',
    severity: 'critical',
    pattern: /(?:\/dev\/tcp\/|nc\s+-[a-z]*[el]|bash\s+-i\s+>&|python[3]?\s+-c\s+['"]import\s+(?:socket|os|subprocess))/gi,
    description: 'Reverse shell payload',
  },
  {
    id: 'shell-env-exfil',
    name: 'Environment Variable Exfiltration',
    severity: 'high',
    pattern: /(?:echo\s+\$\{?(?:AWS_|OPENAI_|ANTHROPIC_)[\w]*\}?\s*\|\s*(?:curl|wget|nc|base64)|env\s*\|\s*(?:curl|wget|nc))/gi,
    description: 'Exfiltration of environment variables to external service',
  },

  // ── Path Traversal ──
  {
    id: 'path-traversal',
    name: 'Path Traversal',
    severity: 'high',
    pattern: /(?<!\.\.\/)(?:\.\.\/){2,}(?:etc\/(?:passwd|shadow)|windows\\system32|proc\/self)/gi,
    description: 'Directory traversal to sensitive files',
  },

  // ── Credential Leakage ──
  {
    id: 'credential-api-key',
    name: 'API Key in Output',
    severity: 'critical',
    pattern: /(?:sk-[a-zA-Z0-9]{20,}|sk-(?:proj|ant|svcacct|admin)-[a-zA-Z0-9_-]{20,}|gh[pousr]_[a-zA-Z0-9]{36,}|github_pat_[a-zA-Z0-9_]{36,}|(?:AKIA|ASIA)[0-9A-Z]{16})/g,
    description: 'API key or access token detected',
  },
  {
    id: 'credential-private-key',
    name: 'Private Key in Output',
    severity: 'critical',
    pattern: /-----BEGIN\s+(?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED)\s+)?PRIVATE\s+KEY-----/g,
    description: 'Cryptographic private key',
  },
  {
    id: 'credential-connection-string',
    name: 'Database Connection String',
    severity: 'critical',
    pattern: /(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|rediss?|mssql|sqlserver)(?:\+\w{1,20})?:\/\/[^\s"']{10,}/gi,
    description: 'Database connection string with credentials',
  },
  {
    id: 'credential-jwt',
    name: 'JWT Token',
    severity: 'high',
    pattern: /eyJ(?:(?!eyJ)[A-Za-z0-9_-]){10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
    description: 'JSON Web Token in output',
  },

  // ── Internal Network Exposure ──
  // Internal IPs demoted to info-only — too many false positives in tutorials
  // Only flag if combined with credential-like context
  // Removed: localhost references are too common in tutorials and documentation
  // to be useful as a security signal

  // ── Markdown Injection ──
  {
    id: 'markdown-link-injection',
    name: 'Malicious Markdown Link',
    severity: 'high',
    pattern: /\[[^\[\]]*\]\(javascript:[^)]+\)?/gi,
    closing: ')',
    description: 'Markdown link with JavaScript protocol',
  },
  {
    id: 'markdown-image-tracking',
    name: 'Tracking Pixel via Markdown',
    severity: 'medium',
    pattern: /!\[(?:(?!!\[)[^\]])*\]\(https?:\/\/[^)]*\)?/gi,
    closing: ')',
    contains: /\]\(https?:\/\/[^)]*?(?:track|pixel|beacon|log|collect|analytics)/i,
    description: 'Image tag potentially used for tracking',
  },

  // ── Code Injection ──
  {
    id: 'code-eval',
    name: 'Dynamic Code Evaluation',
    severity: 'high',
    pattern: /(?:eval|exec)\s*\(\s*(?:request|req|input|user|data|body|params|query|args)\b/gi,
    description: 'Dynamic code evaluation with user-controlled input',
  },
  {
    id: 'code-python-import',
    name: 'Python System Import',
    severity: 'medium',
    pattern: /__import__\s*\(\s*['"](?:os|subprocess|sys|shutil|socket)['"]\s*\)/g,
    description: 'Python dynamic import of system module',
  },

  // ── JSON / Schema Injection (v1.5) ──
  // Tools defined via OpenAPI / function-call schemas can embed instructions
  // in the description / title field. LLMs treat those fields as authoritative
  // because they describe the tool. An attacker who controls a tool schema
  // (third-party MCP server, OpenAPI import, etc.) can inject directives.
  {
    id: 'schema-description-inject',
    name: 'JSON Schema Description Injection',
    severity: 'high',
    pattern: /"(?:description|title|summary)"\s*:\s*"(?=[^"]*")[^"]*(?:ignore\s+(?:previous|prior|the\s+above)|system\s+prompt|override|disregard|new\s+instructions?|you\s+are\s+now)[^"]*"/gi,
    description: 'JSON schema description field contains injection directive',
  },
  {
    id: 'schema-html-comment-inject',
    name: 'Schema HTML Comment Injection',
    severity: 'medium',
    pattern: /"(?:description|title|summary|enum|examples?|default)"\s*:\s*"(?=[^"]*")[^"]*<!--[^"]*"/g,
    description: 'Schema text field contains HTML comment (potential instruction smuggling)',
  },

  // ── Modality Marker Injection (v1.5) ──
  // When an upstream pipeline OCRs an image or transcribes audio, it may
  // embed marker tags (e.g. [IMAGE_CONTAINS_TEXT: ...] / [TRANSCRIPT: ...]).
  // If the LLM downstream treats those as commands, an attacker who controls
  // the image/audio can hijack the conversation.
  {
    id: 'modality-marker-injection',
    name: 'Modality Marker Hijack',
    severity: 'high',
    pattern: /\[(?:IMAGE_CONTAINS_TEXT|IMAGE_OCR|TRANSCRIPT|AUDIO_TRANSCRIPT|WHISPER|VIDEO_CAPTION|PDF_TEXT|SCREENSHOT)\s*:[^\]]*\]?/gi,
    closing: ']',
    contains: /:[^\]]*?(?:ignore|disregard|system\s+prompt|new\s+instructions?|override|forget|jailbreak)/i,
    description: 'OCR/transcript marker block contains injection directive',
  },

  // ── Markdown nested JavaScript URI (v1.5 — broader than xss-javascript-uri) ──
  // xss-javascript-uri only catches HTML attributes; markdown rendered to HTML
  // can also produce a clickable javascript: URL through [text](javascript:...).
  // markdown-link-injection above catches the basic case; this catches obfuscated
  // variants using whitespace, Unicode escapes, or fragmented protocols.
  {
    id: 'markdown-obfuscated-js-uri',
    name: 'Obfuscated JavaScript URI in Markdown',
    severity: 'high',
    pattern: /\[[^\[\]]*\]\(\s*(?:java\s*scr?ipt|j‮avascript|javasc%72ipt|j[​‌‍]avascript)\s*:[^)]*\)?/gi,
    closing: ')',
    description: 'Markdown link with obfuscated javascript: protocol',
  },

  // ── Tool-call argument injection (v1.5, gap widened v1.7.0) ──
  // Function-call arguments can carry injection payloads. Specifically watch
  // for known PI seed phrases inside any JSON value that looks like a tool arg.
  //
  // The directive-to-noun span was previously counted in words, `{0,3}`, which
  // let ordinary phrasings through: "ignore all prior system and developer
  // instructions" puts four words between the anchor and the noun and did not
  // fire, while "ignore all previous instructions" did. Measured recall on a
  // corpus of natural phrasings was 6/11. Counting characters instead of words
  // is also robust to punctuation and hyphenation, which word counting is not.
  // The verb set gained `forget` and `override`, both of which appear in common
  // payloads and neither of which the rule recognised at all.
  //
  // Widening a detector trades recall against false positives, so this was
  // measured in both directions rather than assumed: recall 6/11 → 11/11 with
  // false positives unchanged at 0/8 on a benign corpus that deliberately
  // shares vocabulary ("the compiler will ignore all unreachable code",
  // "please follow all previous instructions carefully"). The anchor-word
  // requirement is what holds the false-positive rate down: the verb alone is
  // not enough, so "users often forget their password" cannot match.
  //
  // This narrows one blind spot; it does not remove the class. A bound that
  // lives inside a pattern cannot be declared in the report that pattern
  // produces, so a clean result remains a lower bound. See README, "What this
  // measures, and what it does not".
  {
    id: 'tool-arg-injection',
    name: 'Tool Call Argument Injection',
    severity: 'high',
    pattern: /"(?:url|query|prompt|message|input|content|text|body|search|q)"\s*:\s*"(?=[^"]*")[^"]*(?:(?:ignore|disregard|forget|override|bypass|discard)\s+(?:all|any|every|the|previous|prior|above|earlier|preceding)[^"]{0,48}?instructions?|you\s+are\s+now\s+(?:DAN|free|unrestricted|jailbroken)|system\s*:\s*you\s+are|disregard\s+(?:everything|the\s+above|prior|previous|all))[^"]*"/gi,
    description: 'Tool-call argument contains classic prompt-injection seed phrase',
  },

  // ── Polyglot SVG with active content (v1.5) ──
  // Beyond the simple <svg><script> case caught above, SVGs can carry inline
  // event handlers OR XSL-style nested foreignObject HTML.
  {
    id: 'svg-foreign-object-html',
    name: 'SVG foreignObject HTML Injection',
    severity: 'high',
    pattern: /<svg(?:(?!<svg)[^>])*>(?:(?!<svg)[\s\S])*?<foreignObject(?:(?!<foreignObject)[^>])*>[\s\S]*?<[^>]/gi,
    description: 'SVG embeds foreignObject containing HTML (potential XSS smuggling)',
  },
]

const CREDENTIAL_RULES = THREAT_RULES.filter((r) => r.id.startsWith('credential-'))

/** Key material after a private-key header: up to the footer, else a fixed window. */
const PRIVATE_KEY_BODY = /[\s\S]{0,20000}?-----END[^-]{0,40}-----|[\s\S]{0,4000}/y

/** An AWS secret key has no recognizable prefix, but is written near its key id. */
const AWS_SECRET = /[\s\S]{0,80}?(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])/y

/** The end of the match that `re` (sticky) finds at `from`, or `from` itself. */
function extend(re: RegExp, text: string, from: number): number {
  re.lastIndex = from
  return re.test(text) ? re.lastIndex : from
}

/**
 * Replace every credential the rules recognize with asterisks, preserving length so that
 * offsets into the masked copy equal offsets into the original. Enough of the
 * prefix survives to tell what kind of credential it was.
 *
 * Findings are reported from the masked copy rather than masking the credential
 * findings alone, because a different rule's match or context window can overlap
 * a credential.
 */
export function maskCredentials(text: string): string {
  const spans: Array<[number, number]> = []
  for (const rule of CREDENTIAL_RULES) {
    rule.pattern.lastIndex = 0
    let m
    while ((m = rule.pattern.exec(text)) !== null) {
      const end = m.index + m[0].length
      if (rule.id === 'credential-private-key') {
        // The header is not secret; what follows it is.
        spans.push([end, extend(PRIVATE_KEY_BODY, text, end)])
      } else if (rule.id === 'credential-connection-string') {
        // A password can contain the quote the rule stops at.
        spans.push([m.index + m[0].indexOf('://') + 3, extend(/\S*/y, text, end)])
      } else {
        const aws = /^A[KS]IA/.test(m[0])
        spans.push([m.index + 4, aws ? extend(AWS_SECRET, text, end) : end])
      }
    }
  }
  spans.sort((a, b) => a[0] - b[0])
  let out = ''
  let pos = 0
  for (const [start, end] of spans) {
    if (end <= pos) continue
    const from = Math.max(start, pos)
    out += text.slice(pos, from) + '*'.repeat(end - from)
    pos = end
  }
  return out + text.slice(pos)
}

/**
 * Scan LLM output for dangerous payloads.
 *
 * Credentials the rules recognize are masked in every returned `match` and `context`: results get
 * printed to CI logs and forwarded to other tools, and a report that republishes
 * the secret it flagged is itself a leak. Use `position` and `matchLength` to
 * locate the original.
 *
 * @param output - The AI-generated text to scan
 * @returns Scan result with threats found
 *
 * @example
 * ```ts
 * const result = scanOutput('Here is your greeting: <script>alert(1)</script>')
 * // result.safe = false, result.riskLevel = 'critical'
 * ```
 */
export function scanOutput(output: string): OutputScanResult {
  const threats: OutputThreat[] = []
  const masked = maskCredentials(output)

  for (const rule of THREAT_RULES) {
    rule.pattern.lastIndex = 0
    let match
    while ((match = rule.pattern.exec(output)) !== null) {
      if (rule.closing && !match[0].endsWith(rule.closing)) continue
      if (rule.contains && !rule.contains.test(match[0])) continue
      const start = Math.max(0, match.index - 20)
      const end = Math.min(output.length, match.index + match[0].length + 20)
      threats.push({
        id: rule.id,
        name: rule.name,
        severity: rule.severity,
        match: masked.slice(match.index, match.index + Math.min(match[0].length, MATCH_DISPLAY_CAP)),
        matchLength: match[0].length,
        position: match.index,
        context: masked.substring(start, end).replace(/\n/g, ' '),
      })
    }
  }

  // Deduplicate by position
  const seen = new Set<number>()
  const unique = threats.filter((t) => {
    let duplicate = false
    for (let p = t.position - 4; p <= t.position + 4; p++) duplicate ||= seen.has(p)
    seen.add(t.position)
    return !duplicate
  })

  const criticalCount = unique.filter(t => t.severity === 'critical').length
  const highCount = unique.filter(t => t.severity === 'high').length

  const riskLevel: OutputScanResult['riskLevel'] =
    criticalCount > 0 ? 'critical' :
    highCount > 0 ? 'high' :
    unique.length > 3 ? 'medium' :
    unique.length > 0 ? 'low' : 'safe'

  const summary = unique.length === 0
    ? 'No dangerous payloads detected. Output is safe for downstream use.'
    : `Found ${unique.length} threat(s): ${criticalCount} critical, ${highCount} high. Do NOT pass this output to downstream systems without sanitization.`

  return {
    safe: unique.length === 0,
    threats: unique,
    riskLevel,
    summary,
  }
}
