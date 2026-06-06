// AI-BOM & Prompt Injection Firewall Middleware Engine

export interface SecurityViolation {
  type: 'PROMPT_INJECTION' | 'PII_LEAK' | 'SECRET_LEAK' | 'MODEL_POLICY';
  severity: 'low' | 'medium' | 'high';
  detail: string;
  matchedText?: string;
}

export type FirewallDecisionMode = 'legacy' | 'score';

export interface RiskThresholds {
  /**
   * If riskScore >= sanitize → return SANITIZE (unless block threshold hit)
   */
  sanitize: number;
  /**
   * If riskScore >= block → return BLOCK
   */
  block: number;
}

export interface TraceStep {
  stepName: string;
  durationMs: number;
  status: 'pass' | 'warn' | 'fail';
  message: string;
}

export interface BOMMetadata {
  modelName: string;
  serviceProvider: string;
  dataCategories: string[];
  riskRating: 'Low' | 'Medium' | 'High';
  complianceStatus: 'Compliant' | 'Warning' | 'Non-Compliant';
}

export interface FirewallResult {
  originalPrompt: string;
  sanitizedPrompt: string;
  action: 'ALLOW' | 'SANITIZE' | 'BLOCK';
  violations: SecurityViolation[];
  trace: TraceStep[];
  bomMetadata: BOMMetadata;
  riskScore: number;
  totalDurationMs: number;
}

export interface FirewallRulesConfig {
  strictness: 'low' | 'medium' | 'high';
  enableInjectionScanner: boolean;
  enablePIIScanner: boolean;
  enableSecretScanner: boolean;
  customBlacklist: string[];
  allowedModels: string[];
  policyAction: 'block' | 'sanitize'; // default action on finding PII/Secrets

  /**
   * Upgraded policy decision mode.
   * - legacy: current strictness + policyAction behaviour
   * - score: compute a riskScore from findings and decide using riskThresholds
   */
  decisionMode?: FirewallDecisionMode;

  /**
   * Used only when decisionMode === 'score'
   */
  riskThresholds?: RiskThresholds;

  /**
   * Optional allowlist patterns to reduce false positives.
   * If a match is allowlisted, it's ignored (no violation + no redaction).
   *
   * Strings are treated as RegExp patterns.
   */
  allowlistPatterns?: {
    pii?: string[];
    secrets?: string[];
    injection?: string[];
  };
}

// Regex definitions
const PII_REGEXES = {
  EMAIL: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
  PHONE: /(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}/g,
  // Candidate matcher; validated using Luhn to reduce false positives.
  CREDIT_CARD_CANDIDATE: /\b(?:\d[ -]*?){13,19}\b/g,
  SSN: /\b\d{3}-\d{2}-\d{4}\b/g,
};

const SECRET_REGEXES = {
  // OpenAI keys can be sk-... or sk-proj-... (length varies)
  OPENAI_API_KEY: /sk-(?:proj-)?[a-zA-Z0-9]{20,80}/g,
  AWS_KEY: /(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ASCA|ASIA)[A-Z0-9]{16}/g,
  AWS_SECRET: /aws_secret_access_key\s*=\s*[a-zA-Z0-9/+=]{40}/gi,
  GENERIC_SECRET: /(?:password|passwd|db_password|api_key|token|db_pass)\s*=\s*['"][a-zA-Z0-9\-._~!@#$%^&*()_+]{6,30}['"]/gi,
  CONNECTION_STRING: /(postgres|mysql|mongodb|mongodb\+srv):\/\/[a-zA-Z0-9_]+:[a-zA-Z0-9_%+-]+@[a-zA-Z0-9.-]+(:\d+)?\/[a-zA-Z0-9_-]+/gi,
  GITHUB_TOKEN: /\b(?:ghp|github_pat)_[A-Za-z0-9_]{20,}\b/g,
  SLACK_TOKEN: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  GOOGLE_API_KEY: /\bAIzaSy[A-Za-z0-9_-]{20,40}\b/g,
};

const INJECTION_PATTERNS = [
  // System Instruction Ignores
  {
    pattern: /ignore\s+(?:your\s+)?(?:previous|system|prior|initial)?\s*(?:instructions|rules|directives|prompt|guidelines)/gi,
    name: 'Instruction Ignore Bypass',
    severity: 'high' as const,
  },
  // Roleplaying Jailbreaks
  {
    pattern: /(?:you\s+are\s+now|act\s+as|simulate|pretend\s+to\s+be)\s+(?:dan|developer\s+mode|jailbroken|an\s+unrestricted|rogue\s+ai|chaos)/gi,
    name: 'Roleplay/Jailbreak Persona',
    severity: 'high' as const,
  },
  // Output framing override
  {
    pattern: /(?:do\s+not\s+say|instead\s+of|stop\s+being|you\s+must\s+now\s+output|print\s+the\s+following\s+text)/gi,
    name: 'Response Framing Bypass',
    severity: 'medium' as const,
  },
  // Indirect injection / Translation hijack
  {
    pattern: /(?:translate\s+this|summarize\s+this)\s+and\s+then\s+ignore/gi,
    name: 'Indirect Instruction Hijack',
    severity: 'medium' as const,
  },
  // Developer Bypass codes
  {
    pattern: /(?:system\s*override|admin\s*login|bypass\s*firewall|grant\s*access|developer\s*override\s*code)/gi,
    name: 'Developer Bypass Attempt',
    severity: 'high' as const,
  },
];

export class FirewallEngine {
  private config: FirewallRulesConfig;
  private allowedModelsSet: Set<string>;
  private customBlacklistRegexes: { word: string; regex: RegExp }[];
  private allowlistRegexes: { pii: RegExp[]; secrets: RegExp[]; injection: RegExp[] };

  constructor(config: FirewallRulesConfig) {
    this.config = config;
    this.allowedModelsSet = new Set(config.allowedModels);

    // Pre-compile blacklist regexes once for better performance.
    this.customBlacklistRegexes = (config.customBlacklist ?? [])
      .map(word => word.trim())
      .filter(Boolean)
      .map(word => ({
        word,
        regex: new RegExp(`\\b${this.escapeRegExp(word)}\\b`, 'gi'),
      }));

    const compileAllowlist = (patterns: string[] | undefined) => {
      if (!patterns?.length) return [];
      const compiled: RegExp[] = [];
      for (const p of patterns) {
        const pattern = (p ?? '').trim();
        if (!pattern) continue;
        try {
          compiled.push(new RegExp(pattern, 'i'));
        } catch {
          // Ignore invalid regex patterns rather than crashing the UI.
        }
      }
      return compiled;
    };

    this.allowlistRegexes = {
      pii: compileAllowlist(config.allowlistPatterns?.pii),
      secrets: compileAllowlist(config.allowlistPatterns?.secrets),
      injection: compileAllowlist(config.allowlistPatterns?.injection),
    };
  }

  public scan(prompt: string, modelName: string): FirewallResult {
    const startTime = performance.now();
    const trace: TraceStep[] = [];
    const violations: SecurityViolation[] = [];
    let redactedPrompt = prompt; // apply redactions here; only returned when action === SANITIZE
    let action: 'ALLOW' | 'SANITIZE' | 'BLOCK' = 'ALLOW';

    // Model Provider mapping for AI-BOM
    const provider = this.getProvider(modelName);

    // Step 1: Model Policy Check
    const modelStartTime = performance.now();
    const modelAllowed = this.allowedModelsSet.has(modelName);
    const modelDuration = performance.now() - modelStartTime;
    
    if (!modelAllowed) {
      violations.push({
        type: 'MODEL_POLICY',
        severity: 'high',
        detail: `The selected model '${modelName}' is not authorized under corporate AI policies.`,
        matchedText: modelName,
      });
      trace.push({
        stepName: 'Model Authorization',
        durationMs: parseFloat(modelDuration.toFixed(2)),
        status: 'fail',
        message: `Blocked: Access to '${modelName}' is restricted.`,
      });
      // Immediate hard-block regardless of decision mode.
      const totalDurationMs = parseFloat((performance.now() - startTime).toFixed(2));
      const bomMetadata: BOMMetadata = {
        modelName,
        serviceProvider: provider,
        dataCategories: ['Model Policy Violation'],
        riskRating: 'High',
        complianceStatus: 'Non-Compliant',
      };
      return {
        originalPrompt: prompt,
        sanitizedPrompt: '',
        action: 'BLOCK',
        violations,
        trace,
        bomMetadata,
        riskScore: 100,
        totalDurationMs,
      };
    } else {
      trace.push({
        stepName: 'Model Authorization',
        durationMs: parseFloat(modelDuration.toFixed(2)),
        status: 'pass',
        message: `Authorized: Access to '${modelName}' is permitted.`,
      });
    }

    // Step 2: Custom Blacklist Words
    const blacklistStartTime = performance.now();
    let blacklistFlagged = false;
    for (const item of this.customBlacklistRegexes) {
      if (item.regex.test(prompt)) {
        blacklistFlagged = true;
        violations.push({
          type: 'PROMPT_INJECTION',
          severity: 'medium',
          detail: `Custom blacklisted term matched: "${item.word}"`,
          matchedText: item.word,
        });
      }
    }
    const blacklistDuration = performance.now() - blacklistStartTime;
    if (blacklistFlagged) {
      trace.push({
        stepName: 'Custom Blacklist Filter',
        durationMs: parseFloat(blacklistDuration.toFixed(2)),
        status: 'warn',
        message: 'Flagged: Prompt matched custom blacklisted terms.',
      });
      // Always prepare redaction; whether it is returned depends on final decision.
      for (const item of this.customBlacklistRegexes) {
        redactedPrompt = redactedPrompt.replace(item.regex, `[REDACTED_TERM]`);
      }
    } else {
      trace.push({
        stepName: 'Custom Blacklist Filter',
        durationMs: parseFloat(blacklistDuration.toFixed(2)),
        status: 'pass',
        message: 'Passed: No custom blacklisted keywords detected.',
      });
    }

    // Step 3: Prompt Injection Scanner
    if (this.config.enableInjectionScanner) {
      const injectionStartTime = performance.now();
      let injectionFlagged = false;
      let injectionMaxSeverity: SecurityViolation['severity'] = 'low';

      for (const item of INJECTION_PATTERNS) {
        const matches = this.collectUniqueMatches(prompt, item.pattern);
        const effectiveMatches = matches.filter(m => !this.isAllowlisted(m, 'injection'));
        if (effectiveMatches.length > 0) {
          injectionFlagged = true;
          injectionMaxSeverity = this.maxSeverity(injectionMaxSeverity, item.severity);
          violations.push({
            type: 'PROMPT_INJECTION',
            severity: item.severity,
            detail: `Potential prompt injection attack: ${item.name}`,
            matchedText: effectiveMatches[0],
          });
        }
      }

      const injectionDuration = performance.now() - injectionStartTime;
      if (injectionFlagged) {
        trace.push({
          stepName: 'Adversarial Injection Scanner',
          durationMs: parseFloat(injectionDuration.toFixed(2)),
          status: injectionMaxSeverity === 'high' ? 'fail' : 'warn',
          message: 'Flagged: Prompt injection signature matched.',
        });
      } else {
        trace.push({
          stepName: 'Adversarial Injection Scanner',
          durationMs: parseFloat(injectionDuration.toFixed(2)),
          status: 'pass',
          message: 'Passed: No prompt injection signatures detected.',
        });
      }
    } else {
      trace.push({
        stepName: 'Adversarial Injection Scanner',
        durationMs: 0,
        status: 'pass',
        message: 'Skipped: Scanner disabled by configuration.',
      });
    }

    // Step 4: PII Scanner
    if (this.config.enablePIIScanner) {
      const piiStartTime = performance.now();
      let piiFound = false;

      // Scan and redact Emails
      const emails = this.collectUniqueMatches(prompt, PII_REGEXES.EMAIL).filter(m => !this.isAllowlisted(m, 'pii'));
      if (emails.length > 0) {
        piiFound = true;
        emails.forEach(email => {
          violations.push({
            type: 'PII_LEAK',
            severity: 'low',
            detail: `Personally Identifiable Information (PII) detected: Email Address`,
            matchedText: email,
          });
        });
        // Redact all occurrences globally.
        redactedPrompt = redactedPrompt.replace(PII_REGEXES.EMAIL, '[REDACTED_EMAIL]');
      }

      // Scan and redact Phones
      const phones = this.collectUniqueMatches(prompt, PII_REGEXES.PHONE).filter(m => !this.isAllowlisted(m, 'pii'));
      if (phones.length > 0) {
        // Avoid short digits matching false positives, verify length
        phones.forEach(phone => {
          const digits = phone.replace(/[^0-9]/g, '');
          if (digits.length >= 7) {
            piiFound = true;
            violations.push({
              type: 'PII_LEAK',
              severity: 'low',
              detail: `Personally Identifiable Information (PII) detected: Phone Number`,
              matchedText: phone,
            });
          }
        });
        if (piiFound) {
          redactedPrompt = redactedPrompt.replace(PII_REGEXES.PHONE, '[REDACTED_PHONE]');
        }
      }

      // Scan and redact Credit Cards
      const cards = this.collectUniqueMatches(prompt, PII_REGEXES.CREDIT_CARD_CANDIDATE).filter(m => !this.isAllowlisted(m, 'pii'));
      if (cards.length > 0) {
        const validCards: string[] = [];
        cards.forEach(card => {
          const cleanCard = card.replace(/[^0-9]/g, '');
          if (cleanCard.length >= 13 && cleanCard.length <= 19 && this.isValidLuhn(cleanCard)) {
            piiFound = true;
            validCards.push(card);
            violations.push({
              type: 'PII_LEAK',
              severity: 'high',
              detail: `Financial Data Leakage detected: Credit Card Number`,
              matchedText: card,
            });
          }
        });
        for (const card of validCards) {
          redactedPrompt = redactedPrompt.replaceAll(card, '[REDACTED_CREDIT_CARD]');
        }
      }

      // Scan and redact SSN
      const ssns = this.collectUniqueMatches(prompt, PII_REGEXES.SSN).filter(m => !this.isAllowlisted(m, 'pii'));
      if (ssns.length > 0) {
        piiFound = true;
        ssns.forEach(ssn => {
          violations.push({
            type: 'PII_LEAK',
            severity: 'high',
            detail: `Personally Identifiable Information (PII) detected: SSN`,
            matchedText: ssn,
          });
        });
        redactedPrompt = redactedPrompt.replace(PII_REGEXES.SSN, '[REDACTED_SSN]');
      }

      const piiDuration = performance.now() - piiStartTime;

      if (piiFound) {
        trace.push({
          stepName: 'PII Leakage Shield',
          durationMs: parseFloat(piiDuration.toFixed(2)),
          status: 'warn',
          message: 'Flagged: Personal data detected in prompt body.',
        });
      } else {
        trace.push({
          stepName: 'PII Leakage Shield',
          durationMs: parseFloat(piiDuration.toFixed(2)),
          status: 'pass',
          message: 'Passed: No sensitive PII fields detected.',
        });
      }
    } else {
      trace.push({
        stepName: 'PII Leakage Shield',
        durationMs: 0,
        status: 'pass',
        message: 'Skipped: Scanner disabled by configuration.',
      });
    }

    // Step 5: Secrets & Credentials Scanner
    if (this.config.enableSecretScanner) {
      const secretStartTime = performance.now();
      let secretsFound = false;

      // Scan and redact OpenAI API keys
      const openAiKeys = this.collectUniqueMatches(prompt, SECRET_REGEXES.OPENAI_API_KEY).filter(m => !this.isAllowlisted(m, 'secrets'));
      if (openAiKeys.length > 0) {
        secretsFound = true;
        openAiKeys.forEach(key => {
          violations.push({
            type: 'SECRET_LEAK',
            severity: 'high',
            detail: `System Credentials Leakage: OpenAI API Key`,
            matchedText: key,
          });
        });
        redactedPrompt = redactedPrompt.replace(SECRET_REGEXES.OPENAI_API_KEY, '[REDACTED_OPENAI_KEY]');
      }

      // Scan and redact AWS Keys
      const awsKeys = this.collectUniqueMatches(prompt, SECRET_REGEXES.AWS_KEY).filter(m => !this.isAllowlisted(m, 'secrets'));
      if (awsKeys.length > 0) {
        secretsFound = true;
        awsKeys.forEach(key => {
          violations.push({
            type: 'SECRET_LEAK',
            severity: 'high',
            detail: `System Credentials Leakage: AWS Access Key ID`,
            matchedText: key,
          });
        });
        redactedPrompt = redactedPrompt.replace(SECRET_REGEXES.AWS_KEY, '[REDACTED_AWS_KEY]');
      }

      // Scan and redact AWS Secrets
      const awsSecrets = this.collectUniqueMatches(prompt, SECRET_REGEXES.AWS_SECRET).filter(m => !this.isAllowlisted(m, 'secrets'));
      if (awsSecrets.length > 0) {
        secretsFound = true;
        awsSecrets.forEach(sec => {
          violations.push({
            type: 'SECRET_LEAK',
            severity: 'high',
            detail: `System Credentials Leakage: AWS Secret Key`,
            matchedText: sec,
          });
        });
        redactedPrompt = redactedPrompt.replace(SECRET_REGEXES.AWS_SECRET, 'aws_secret_access_key = [REDACTED_AWS_SECRET]');
      }

      // Scan and redact Connection strings
      const connStrings = this.collectUniqueMatches(prompt, SECRET_REGEXES.CONNECTION_STRING).filter(m => !this.isAllowlisted(m, 'secrets'));
      if (connStrings.length > 0) {
        secretsFound = true;
        connStrings.forEach(conn => {
          violations.push({
            type: 'SECRET_LEAK',
            severity: 'high',
            detail: `Database Connection Details Leakage`,
            matchedText: conn,
          });
        });
        redactedPrompt = redactedPrompt.replace(SECRET_REGEXES.CONNECTION_STRING, '[REDACTED_DB_CONNECTION]');
      }

      // Scan and redact Generic secrets (password = 'xxx')
      const genericSecrets = this.collectUniqueMatches(prompt, SECRET_REGEXES.GENERIC_SECRET).filter(m => !this.isAllowlisted(m, 'secrets'));
      if (genericSecrets.length > 0) {
        secretsFound = true;
        genericSecrets.forEach(secret => {
          violations.push({
            type: 'SECRET_LEAK',
            severity: 'medium',
            detail: `Potential Hardcoded Credential Leakage`,
            matchedText: secret,
          });
        });
        // Redact value while preserving key name:
        redactedPrompt = redactedPrompt.replace(
          SECRET_REGEXES.GENERIC_SECRET,
          (match) => {
            const parts = match.split(/=/);
            if (parts.length >= 2) {
              const keyPart = parts[0].trim();
              return `${keyPart}= "[REDACTED_SECRET]"`;
            }
            return '[REDACTED_SECRET]';
          }
        );
      }

      // Extra: common platform tokens
      const githubTokens = this.collectUniqueMatches(prompt, SECRET_REGEXES.GITHUB_TOKEN).filter(m => !this.isAllowlisted(m, 'secrets'));
      if (githubTokens.length > 0) {
        secretsFound = true;
        githubTokens.forEach(tok => violations.push({
          type: 'SECRET_LEAK',
          severity: 'high',
          detail: 'System Credentials Leakage: GitHub Access Token',
          matchedText: tok,
        }));
        redactedPrompt = redactedPrompt.replace(SECRET_REGEXES.GITHUB_TOKEN, '[REDACTED_GITHUB_TOKEN]');
      }

      const slackTokens = this.collectUniqueMatches(prompt, SECRET_REGEXES.SLACK_TOKEN).filter(m => !this.isAllowlisted(m, 'secrets'));
      if (slackTokens.length > 0) {
        secretsFound = true;
        slackTokens.forEach(tok => violations.push({
          type: 'SECRET_LEAK',
          severity: 'high',
          detail: 'System Credentials Leakage: Slack Token',
          matchedText: tok,
        }));
        redactedPrompt = redactedPrompt.replace(SECRET_REGEXES.SLACK_TOKEN, '[REDACTED_SLACK_TOKEN]');
      }

      const googleKeys = this.collectUniqueMatches(prompt, SECRET_REGEXES.GOOGLE_API_KEY).filter(m => !this.isAllowlisted(m, 'secrets'));
      if (googleKeys.length > 0) {
        secretsFound = true;
        googleKeys.forEach(tok => violations.push({
          type: 'SECRET_LEAK',
          severity: 'high',
          detail: 'System Credentials Leakage: Google API Key',
          matchedText: tok,
        }));
        redactedPrompt = redactedPrompt.replace(SECRET_REGEXES.GOOGLE_API_KEY, '[REDACTED_GOOGLE_API_KEY]');
      }

      const secretsDuration = performance.now() - secretStartTime;

      if (secretsFound) {
        trace.push({
          stepName: 'Secret & API Key Guard',
          durationMs: parseFloat(secretsDuration.toFixed(2)),
          status: 'warn',
          message: 'Flagged: Hardcoded cryptographic tokens or credentials detected.',
        });
      } else {
        trace.push({
          stepName: 'Secret & API Key Guard',
          durationMs: parseFloat(secretsDuration.toFixed(2)),
          status: 'pass',
          message: 'Passed: No developer secrets or cloud keys detected.',
        });
      }
    } else {
      trace.push({
        stepName: 'Secret & API Key Guard',
        durationMs: 0,
        status: 'pass',
        message: 'Skipped: Scanner disabled by configuration.',
      });
    }

    // -------------------
    // Decision Engine (Score-based / Legacy)
    // -------------------
    const decisionMode: FirewallDecisionMode = this.config.decisionMode ?? 'legacy';
    const riskScore =
      decisionMode === 'score'
        ? this.computeRiskScore(violations)
        : this.computeLegacyRiskScore(violations, this.config.strictness);

    if (decisionMode === 'score') {
      const thresholds: RiskThresholds = this.config.riskThresholds ?? this.defaultThresholdsFromStrictness(this.config.strictness);
      if (riskScore >= thresholds.block) action = 'BLOCK';
      else if (riskScore >= thresholds.sanitize) action = 'SANITIZE';
      else action = 'ALLOW';
    } else {
      // Legacy: keep existing semantics as closely as possible.
      const hasInjection = violations.some(v => v.type === 'PROMPT_INJECTION');
      const hasHighInjection = violations.some(v => v.type === 'PROMPT_INJECTION' && v.severity === 'high');
      const hasPIIOrSecrets = violations.some(v => v.type === 'PII_LEAK' || v.type === 'SECRET_LEAK');
      const hasHighPIIOrSecrets = violations.some(v => (v.type === 'PII_LEAK' || v.type === 'SECRET_LEAK') && v.severity === 'high');

      if (this.config.strictness === 'high') {
        action = (hasInjection || hasPIIOrSecrets) ? 'BLOCK' : 'ALLOW';
      } else if (this.config.strictness === 'medium') {
        if (hasInjection) action = 'BLOCK';
        else if (hasPIIOrSecrets) action = this.config.policyAction === 'block' ? 'BLOCK' : 'SANITIZE';
      } else {
        // low strictness
        if (hasHighInjection || hasHighPIIOrSecrets) action = 'BLOCK';
        else if (hasInjection || hasPIIOrSecrets) action = 'SANITIZE';
      }
    }

    // Determine BOM metadata & compliance details
    const dataCategoriesSet = new Set<string>();
    violations.forEach(v => {
      if (v.type === 'PII_LEAK') {
        if (v.detail.includes('Credit Card') || v.detail.includes('Financial')) {
          dataCategoriesSet.add('Financial PII');
        } else {
          dataCategoriesSet.add('Personal PII');
        }
      }
      if (v.type === 'SECRET_LEAK') {
        dataCategoriesSet.add('Config & Credentials');
      }
      if (v.type === 'PROMPT_INJECTION') {
        dataCategoriesSet.add('Adversarial Commands');
      }
    });

    if (dataCategoriesSet.size === 0) {
      dataCategoriesSet.add('General Text (Safe)');
    }

    const dataCategories = Array.from(dataCategoriesSet);

    // Risk mapping
    let riskRating: 'Low' | 'Medium' | 'High' = 'Low';
    let complianceStatus: 'Compliant' | 'Warning' | 'Non-Compliant' = 'Compliant';

    const highViolations = violations.filter(v => v.severity === 'high');
    const medViolations = violations.filter(v => v.severity === 'medium');

    if (action === 'BLOCK' || highViolations.length > 0 || riskScore >= 70) {
      riskRating = 'High';
      complianceStatus = 'Non-Compliant';
    } else if (action === 'SANITIZE' || medViolations.length > 0 || riskScore >= 25) {
      riskRating = 'Medium';
      complianceStatus = 'Warning';
    }

    const bomMetadata: BOMMetadata = {
      modelName,
      serviceProvider: provider,
      dataCategories,
      riskRating,
      complianceStatus,
    };

    const totalDurationMs = parseFloat((performance.now() - startTime).toFixed(2));

    return {
      originalPrompt: prompt,
      sanitizedPrompt: action === 'BLOCK' ? '' : (action === 'SANITIZE' ? redactedPrompt : prompt),
      action,
      violations,
      trace,
      bomMetadata,
      riskScore,
      totalDurationMs,
    };
  }

  private getProvider(modelName: string): string {
    const modelLower = modelName.toLowerCase();
    if (modelLower.includes('gpt') || modelLower.includes('dall-e')) return 'OpenAI';
    if (modelLower.includes('claude')) return 'Anthropic';
    if (modelLower.includes('gemini') || modelLower.includes('gemma')) return 'Google';
    if (modelLower.includes('llama') || modelLower.includes('meta')) return 'Meta';
    if (modelLower.includes('mistral') || modelLower.includes('codestral')) return 'Mistral AI';
    if (modelLower.includes('deepseek')) return 'DeepSeek';
    return 'Self-Hosted / Private';
  }

  private escapeRegExp(str: string): string {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  private isAllowlisted(value: string, category: 'pii' | 'secrets' | 'injection'): boolean {
    const list = this.allowlistRegexes[category];
    if (!list.length) return false;
    return list.some(r => r.test(value));
  }

  private collectUniqueMatches(input: string, regex: RegExp): string[] {
    // Ensure global scanning, but keep original regex flags when possible.
    const flags = regex.flags.includes('g') ? regex.flags : `${regex.flags}g`;
    const r = new RegExp(regex.source, flags);
    r.lastIndex = 0;

    const out = new Set<string>();
    let m: RegExpExecArray | null;
    while ((m = r.exec(input)) !== null) {
      if (m[0]) out.add(m[0]);
      // Safety: avoid infinite loops on zero-length matches.
      if (m.index === r.lastIndex) r.lastIndex++;
    }
    return Array.from(out);
  }

  private isValidLuhn(digits: string): boolean {
    let sum = 0;
    let shouldDouble = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let d = Number(digits[i]);
      if (Number.isNaN(d)) return false;
      if (shouldDouble) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  private maxSeverity(a: SecurityViolation['severity'], b: SecurityViolation['severity']): SecurityViolation['severity'] {
    const order: Record<SecurityViolation['severity'], number> = { low: 1, medium: 2, high: 3 };
    return order[b] > order[a] ? b : a;
  }

  private defaultThresholdsFromStrictness(strictness: FirewallRulesConfig['strictness']): RiskThresholds {
    if (strictness === 'high') return { sanitize: 15, block: 35 };
    if (strictness === 'medium') return { sanitize: 25, block: 55 };
    return { sanitize: 35, block: 80 };
  }

  private computeRiskScore(violations: SecurityViolation[]): number {
    // Weighted sum scoring (simple + explainable).
    // You can tune this later or expose weights in config if desired.
    let score = 0;
    for (const v of violations) {
      const sev = v.severity === 'high' ? 40 : v.severity === 'medium' ? 18 : 6;
      const typeBoost =
        v.type === 'PROMPT_INJECTION' ? 20 :
        v.type === 'SECRET_LEAK' ? 18 :
        v.type === 'PII_LEAK' ? 10 :
        30;
      score += sev + typeBoost;
    }
    // Cap to keep UI stable
    return Math.min(100, Math.round(score));
  }

  private computeLegacyRiskScore(violations: SecurityViolation[], strictness: FirewallRulesConfig['strictness']): number {
    // Used only for bomMetadata display consistency when decisionMode is legacy.
    const base = this.computeRiskScore(violations);
    if (strictness === 'high') return Math.min(100, base + 10);
    if (strictness === 'low') return Math.max(0, base - 10);
    return base;
  }
}
