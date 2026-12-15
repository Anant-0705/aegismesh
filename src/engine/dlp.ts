import type { PolicyConfig } from './types.js';
import { DEFAULT_POLICY } from './schemas.js';

export const DLP_PATTERNS: Record<string, RegExp> = {
  'AWS Keys': /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
  'Stripe Keys': /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9_]{8,}\b/g,
  'GitHub Tokens': /\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{10,}\b/g,
  JWTs: /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g,
  'Aadhaar / PAN': /\b(?:\d{4}[ -]?\d{4}[ -]?\d{4}|[A-Z]{5}\d{4}[A-Z])\b/gi,
  'High-Entropy Strings': /[a-zA-Z0-9_+\/=-]{28,}/g,
};

export function shannonEntropy(input: string): number {
  if (!input.length) return 0;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let h = 0;
  for (const count of freq.values()) {
    const p = count / input.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export interface DlpResult {
  hits: string[];
  redacted: string;
  peakEntropy: string;
  matchCount: number;
}

export function scanDlp(rawText: string, policy: PolicyConfig = DEFAULT_POLICY): DlpResult {
  const hits: string[] = [];
  let peak = 0;
  let matchCount = 0;
  let redacted = rawText;

  for (const [name, pattern] of Object.entries(DLP_PATTERNS)) {
    const re = new RegExp(pattern.source, pattern.flags);
    redacted = redacted.replace(re, (value) => {
      const e = shannonEntropy(value);
      peak = Math.max(peak, e);
      if (name === 'High-Entropy Strings' && e < 4.3) {
        return value;
      }
      if (policy.dlp[name]) {
        matchCount += 1;
        if (!hits.includes(name)) hits.push(name);
        return '[REDACTED]';
      }
      return '[REDACTED]';
    });
  }

  return {
    hits,
    redacted,
    peakEntropy: peak.toFixed(2),
    matchCount,
  };
}

export function redactSafe(text: string): string {
  return scanDlp(text, DEFAULT_POLICY).redacted;
}
