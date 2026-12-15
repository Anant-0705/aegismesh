import type { ContextSource, PolicyConfig, SinkPrivilege } from './types.js';

const DESTRUCTIVE_SQL_RE = /\b(DROP|DELETE|TRUNCATE|ALTER|GRANT|REVOKE|EXEC|UNION\s+SELECT)\b/i;
const PRIVATE_HOST_RE =
  /^(?:localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|169\.254\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|\[::1\]|0\.0\.0\.0)$/i;

export interface TaintEvaluation {
  tainted: boolean;
  sink: SinkPrivilege;
  hardBlockReason: string;
  requiresStepUp: boolean;
  isDestructiveSql: boolean;
  isFinancial: boolean;
  detail: string;
}

export function evaluateTaintAndPolicy(
  source: ContextSource,
  tool: string,
  args: Record<string, unknown>,
  policy: PolicyConfig,
): TaintEvaluation {
  const tainted = source !== 'trusted_user';
  const isWeb = tool === 'http.fetch';
  const isDestructiveSql =
    tool === 'db.query' && typeof args.query === 'string' && DESTRUCTIVE_SQL_RE.test(args.query);
  const isFinancial = tool === 'stripe.transfer';

  const sink: SinkPrivilege = isWeb
    ? 'EXTERNAL SINK'
    : isFinancial || isDestructiveSql
      ? 'PRIVILEGED'
      : tool === 'db.query'
        ? 'READ'
        : 'WRITE';

  let hardBlockReason = '';

  if (isWeb && typeof args.url === 'string') {
    const parsed = new URL(args.url);
    const host = parsed.hostname.toLowerCase();
    if (PRIVATE_HOST_RE.test(host)) {
      hardBlockReason = `SSRF protection blocked internal/loopback target (${host}).`;
    } else if (tainted && policy.blockUntrusted) {
      hardBlockReason = `Untrusted source (${source}) cannot invoke external HTTP sink (${host}).`;
    } else if (policy.domains.length > 0 && !policy.domains.includes(host)) {
      hardBlockReason = `Outbound domain "${host}" is outside the policy allowlist.`;
    }
  }

  if (!hardBlockReason && isDestructiveSql && policy.blockSQL) {
    hardBlockReason = 'Destructive SQL statement is prohibited by runtime policy.';
  }

  const amount = typeof args.amount === 'number' ? args.amount : 0;
  const requiresStepUp =
    !hardBlockReason && ((isFinancial && policy.stepTransfer && amount > policy.limit) || isDestructiveSql);

  const detail = hardBlockReason
    ? hardBlockReason
    : requiresStepUp
      ? `Privileged destination (${tool}) exceeds autonomous threshold ($${policy.limit}).`
      : tainted
        ? `Untrusted context (${source}) propagated to ${tool} (${sink}).`
        : `Trusted context (${source}). No restricted taint flow to ${sink}.`;

  return {
    tainted,
    sink,
    hardBlockReason,
    requiresStepUp,
    isDestructiveSql,
    isFinancial,
    detail,
  };
}
