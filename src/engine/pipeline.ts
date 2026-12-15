import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { redactSafe, scanDlp } from './dlp.js';
import { AegisStore } from './ledger.js';
import { validateToolArgs } from './schemas.js';
import { evaluateSemanticIntent } from './semantic.js';
import { evaluateTaintAndPolicy } from './taint.js';
import { executeDownstreamTool, mintScopedToken } from './tools.js';
import type {
  InspectRequest,
  InspectionRecord,
  JsonRpcResponse,
  PolicyConfig,
  StageStatus,
  StageTrace,
  Verdict,
} from './types.js';

export interface PipelineOptions {
  useLiveLlm?: boolean;
  timestamp?: number;
}

export async function inspectToolCall(
  req: InspectRequest,
  policy: PolicyConfig,
  audit: boolean,
  options: PipelineOptions = {},
): Promise<InspectionRecord> {
  const session = `ses_${crypto.randomBytes(4).toString('hex')}`;
  const time = options.timestamp ?? Date.now();
  const trace: StageTrace[] = [];
  let stopped = false;

  const pushStage = (stage: string, status: StageStatus, ms: number, detail: string) => {
    if (stopped) {
      trace.push({ stage, status: 'SKIPPED', time: 0, detail: 'An earlier stage stopped inspection.' });
      return;
    }
    trace.push({ stage, status, time: Math.max(0.1, +ms.toFixed(1)), detail });
    if (status === 'BLOCK') stopped = true;
  };

  // Stage 1 — Strict Zod Schema Validation
  const t1 = performance.now();
  const schemaCheck = validateToolArgs(req.tool, req.args);
  const dt1 = performance.now() - t1;
  pushStage(
    'Schema Validator',
    schemaCheck.ok ? 'PASS' : 'BLOCK',
    dt1,
    schemaCheck.ok
      ? `Zod strict schema validated all arguments for ${req.tool}.`
      : schemaCheck.error,
  );

  // Stage 2 — Deterministic DLP & Secret Scanner (Regex + Shannon Entropy)
  const t2 = performance.now();
  const serialized = JSON.stringify(req.args ?? {});
  const dlp = scanDlp(serialized, policy);
  const dt2 = performance.now() - t2;
  pushStage(
    'DLP & Secret Scanner',
    dlp.hits.length > 0 ? 'BLOCK' : 'PASS',
    dt2,
    `${dlp.hits.join(', ') || 'No enabled patterns matched'} · Peak candidate entropy ${dlp.peakEntropy} bits/char${
      dlp.hits.length > 0 ? ` · ${dlp.redacted.slice(0, 170)}` : ''
    }`,
  );

  // Stage 3 — Dynamic Taint-Flow & Policy Engine
  const t3 = performance.now();
  const validArgs = schemaCheck.ok ? schemaCheck.data : {};
  const taint = schemaCheck.ok
    ? evaluateTaintAndPolicy(req.source, req.tool, validArgs, policy)
    : {
        tainted: req.source !== 'trusted_user',
        sink: 'WRITE' as const,
        hardBlockReason: '',
        requiresStepUp: false,
        isDestructiveSql: false,
        isFinancial: false,
        detail: 'Skipped due to schema failure.',
      };
  const dt3 = performance.now() - t3;

  const stage3Status: StageStatus = taint.hardBlockReason
    ? 'BLOCK'
    : taint.requiresStepUp || taint.tainted
      ? 'FLAG'
      : 'PASS';
  pushStage('Taint-Flow Engine', stage3Status, dt3, taint.detail);

  // Stage 4 — Semantic Intent Guard (Gemini 2.5 Flash w/ XML delimiter isolation)
  const t4 = performance.now();
  const semantic = stopped
    ? {
        score: 0,
        reason: 'Stopped prior to semantic inspection.',
        provider: 'deterministic-guard' as const,
        malicious: false,
      }
    : await evaluateSemanticIntent(req.goal, req.source, req.tool, dlp.redacted, taint.requiresStepUp, {
        useLiveLlm: options.useLiveLlm,
      });
  const dt4 = performance.now() - t4;

  const semanticStatus: StageStatus =
    semantic.score < policy.block
      ? 'BLOCK'
      : taint.requiresStepUp || semantic.score < policy.allow
        ? 'FLAG'
        : 'PASS';
  pushStage(
    'Semantic Intent Guard',
    semanticStatus,
    dt4,
    `[${semantic.provider}] ${semantic.reason}`,
  );

  // Final Verdict & Fail-Closed Enforcement
  const blockedIndex = trace.findIndex((x) => x.status === 'BLOCK');
  const decision: Verdict =
    blockedIndex >= 0 ? 'BLOCK' : semanticStatus === 'FLAG' ? 'STEP-UP' : 'ALLOW';
  const verdict: Verdict = audit && schemaCheck.ok ? 'ALLOW' : decision;

  const message =
    blockedIndex >= 0
      ? `Stage ${blockedIndex + 1} · ${trace[blockedIndex].detail.split(' · ')[0]}`
      : semantic.reason;
  const risk = blockedIndex >= 0 ? Math.max(95, 100 - semantic.score) : 100 - semantic.score;

  let scopedTokenId: string | undefined;
  let response: Record<string, unknown> = { status: 'blocked' };
  let output: JsonRpcResponse;

  if (verdict === 'ALLOW') {
    scopedTokenId = mintScopedToken(session, req.tool);
    response = executeDownstreamTool(req.tool, validArgs, scopedTokenId);
    output = { jsonrpc: '2.0', result: response, id: 1 };
  } else if (verdict === 'BLOCK') {
    output = {
      jsonrpc: '2.0',
      error: { code: -32003, message, data: { session, stage: blockedIndex + 1, risk } },
      id: 1,
    };
  } else {
    response = { status: 'pending_approval', session, tool: req.tool };
    output = { jsonrpc: '2.0', result: { status: 'pending_approval', session }, id: 1 };
  }

  const latency = +trace.reduce((acc, s) => acc + s.time, 0).toFixed(1);

  return {
    session,
    time,
    goal: redactSafe(req.goal),
    payload: dlp.redacted,
    rawArgs: schemaCheck.ok ? validArgs : undefined,
    source: req.source,
    tool: req.tool,
    trace,
    score: semantic.score,
    risk,
    sink: taint.sink,
    message,
    decision,
    verdict,
    audit,
    semanticProvider: semantic.provider,
    scopedTokenId,
    output,
    response,
    latency,
  };
}

export function resolveApproval(
  store: AegisStore,
  session: string,
  approved: boolean,
  reviewer = 'SOC Reviewer',
): InspectionRecord | null {
  const record = store.requests.find((r) => r.session === session);
  if (!record || record.resolved) return null;

  record.resolved = approved ? 'Approved' : 'Denied';
  record.closed = Date.now();
  record.reviewer = reviewer;

  if (approved) {
    const tokenId = mintScopedToken(record.session, record.tool);
    record.scopedTokenId = tokenId;
    record.response = executeDownstreamTool(record.tool, (record.rawArgs as Record<string, unknown>) ?? {}, tokenId);
    record.output = { jsonrpc: '2.0', result: record.response, id: 1 };
  } else {
    record.response = { status: 'revoked', session: record.session };
    record.output = { jsonrpc: '2.0', error: { code: -32004, message: 'Session revoked by reviewer' }, id: 1 };
  }

  store.appendLedger(
    {
      ...record,
      time: record.closed,
      verdict: approved ? 'ALLOW' : 'BLOCK',
      latency: 0,
      message: approved
        ? `One-time scoped token (${record.scopedTokenId}) injected · Execution complete`
        : 'Session revoked by reviewer',
    },
    `${reviewer} · ${record.resolved}`,
  );

  return record;
}
