export type ContextSource =
  | 'trusted_user'
  | 'untrusted_email'
  | 'untrusted_pdf'
  | 'untrusted_web';

export type ToolName =
  | 'db.query'
  | 'stripe.transfer'
  | 'slack.post'
  | 'http.fetch'
  | 'github.push';

export type StageStatus = 'PASS' | 'FLAG' | 'BLOCK' | 'SKIPPED';
export type Verdict = 'ALLOW' | 'BLOCK' | 'STEP-UP';
export type SinkPrivilege = 'READ' | 'WRITE' | 'PRIVILEGED' | 'EXTERNAL SINK';

export interface PolicyConfig {
  allow: number;
  block: number;
  dlp: Record<string, boolean>;
  blockUntrusted: boolean;
  stepTransfer: boolean;
  limit: number;
  blockSQL: boolean;
  domains: string[];
}

export interface InspectRequest {
  goal: string;
  source: ContextSource;
  tool: string;
  args: unknown;
}

export interface StageTrace {
  stage: string;
  status: StageStatus;
  time: number;
  detail: string;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: number | string;
  result?: Record<string, unknown>;
  error?: {
    code: number;
    message: string;
    data?: Record<string, unknown>;
  };
}

export interface InspectionRecord {
  session: string;
  time: number;
  goal: string;
  payload: string;
  rawArgs?: unknown;
  source: ContextSource;
  tool: string;
  trace: StageTrace[];
  score: number;
  risk: number;
  sink: SinkPrivilege;
  message: string;
  decision: Verdict;
  verdict: Verdict;
  audit: boolean;
  semanticProvider: 'gemini-4-hydrogen' | 'gemini-3.5-flash-lite' | 'deterministic-guard';
  scopedTokenId?: string;
  output: JsonRpcResponse;
  response: Record<string, unknown>;
  latency: number;
  resolved?: 'Approved' | 'Denied';
  closed?: number;
  reviewer?: string;
}

export interface LedgerEntry {
  id: number;
  time: number;
  session: string;
  tool: string;
  source: ContextSource;
  risk: number;
  verdict: Verdict;
  latency: number;
  action: string;
  decision: Verdict;
  audit: boolean;
  message: string;
  prev_hash: string;
  hash: string;
}

export interface PersistedState {
  policy: PolicyConfig;
  audit: boolean;
  logs: LedgerEntry[];
  requests: InspectionRecord[];
  tamperBackup: LedgerEntry | null;
}
