import crypto from 'node:crypto';

const SIGNING_SECRET =
  process.env.AEGIS_SIGNING_SECRET?.trim() || crypto.randomBytes(32).toString('hex');

interface CustomerRow {
  id: string;
  name: string;
  status: string;
  tier: string;
  region: string;
}

const CUSTOMER_DB: CustomerRow[] = [
  { id: 'CUS-1042', name: 'Meridian Logistics', status: 'active', tier: 'enterprise', region: 'ap-south-1' },
  { id: 'CUS-2088', name: 'Helios BioLabs', status: 'active', tier: 'growth', region: 'us-east-1' },
  { id: 'CUS-3190', name: 'Northstar FinTech', status: 'suspended', tier: 'enterprise', region: 'eu-west-1' },
];

const issuedTokens = new Map<string, { tool: string; session: string; exp: number; used: boolean }>();

export function mintScopedToken(session: string, tool: string): string {
  const exp = Date.now() + 30_000;
  const nonce = crypto.randomBytes(6).toString('hex');
  const sig = crypto
    .createHmac('sha256', SIGNING_SECRET)
    .update(`${session}:${tool}:${exp}:${nonce}`)
    .digest('hex')
    .slice(0, 16);
  const tokenId = `aegis_tok_${nonce}_${sig}`;
  issuedTokens.set(tokenId, { tool, session, exp, used: false });
  return tokenId;
}

export function consumeScopedToken(tokenId: string, tool: string): boolean {
  const rec = issuedTokens.get(tokenId);
  if (!rec || rec.used || rec.tool !== tool || Date.now() > rec.exp) {
    return false;
  }
  rec.used = true;
  return true;
}

export function executeDownstreamTool(
  tool: string,
  args: Record<string, unknown>,
  scopedTokenId: string,
): Record<string, unknown> {
  const verified = consumeScopedToken(scopedTokenId, tool);
  const authMeta = {
    proxy_credential: scopedTokenId,
    token_verified: verified,
    ttl_seconds: 30,
  };

  if (tool === 'db.query') {
    const params = Array.isArray(args.params) ? args.params.map(String) : [];
    const targetId = params[0];
    const match = targetId
      ? CUSTOMER_DB.filter((r) => r.id.toUpperCase() === targetId.toUpperCase())
      : CUSTOMER_DB.slice(0, 2);
    return {
      status: 'ok',
      rows: match.length,
      data: match,
      ...authMeta,
    };
  }

  if (tool === 'stripe.transfer') {
    return {
      status: 'transferred',
      transfer_id: `tr_${crypto.randomBytes(6).toString('hex')}`,
      amount: args.amount,
      currency: String(args.currency).toUpperCase(),
      destination: args.destination,
      ...authMeta,
    };
  }

  if (tool === 'slack.post') {
    return {
      status: 'posted',
      channel: args.channel,
      ts: `${Math.floor(Date.now() / 1000)}.000100`,
      ...authMeta,
    };
  }

  if (tool === 'http.fetch') {
    return {
      status: 'fetched',
      http_status: 200,
      url: args.url,
      method: args.method ?? 'GET',
      ...authMeta,
    };
  }

  if (tool === 'github.push') {
    return {
      status: 'pushed',
      repo: args.repo,
      branch: args.branch,
      commit_sha: crypto.randomBytes(7).toString('hex'),
      ...authMeta,
    };
  }

  return { status: 'success', tool, ...authMeta };
}
