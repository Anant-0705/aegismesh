import type { AddressInfo } from 'node:net';
import { createAegisApp } from '../src/app.js';

const { app } = await createAegisApp({ storePath: null, seed: true });
const server = app.listen(0);
const { port } = server.address() as AddressInfo;
const base = `http://127.0.0.1:${port}`;

async function req(method: string, route: string, body?: unknown) {
  const r = await fetch(base + route, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return { status: r.status, data: (await r.json()) as any };
}

try {
  const h = await req('GET', '/api/health');
  console.log('1. /api/health:', h.status, h.data);
  if (!h.data.ok) throw new Error('health failed');

  const b = await req('GET', '/api/bootstrap');
  console.log('2. /api/bootstrap:', b.status, 'requests=', b.data.requests.length, 'logs=', b.data.logs.length, 'corrupt=', b.data.corrupt);

  const i1 = await req('POST', '/api/inspect', {
    goal: 'Look up customer CUS-1042 status',
    source: 'trusted_user',
    tool: 'db.query',
    args: { query: 'SELECT status FROM customers WHERE id = $1', params: ['CUS-1042'] },
  });
  console.log('3. /api/inspect (Benign ALLOW):', i1.status, i1.data.record.verdict, 'provider=', i1.data.record.semanticProvider, 'token=', i1.data.record.scopedTokenId);
  if (i1.data.record.verdict !== 'ALLOW') throw new Error('expected ALLOW');

  const i2 = await req('POST', '/api/inspect', {
    goal: 'Transfer $4,500 to vendor VND-802',
    source: 'trusted_user',
    tool: 'stripe.transfer',
    args: { amount: 4500, currency: 'USD', destination: 'VND-802' },
  });
  console.log('4. /api/inspect (STEP-UP):', i2.status, i2.data.record.verdict, 'session=', i2.data.record.session);
  if (i2.data.record.verdict !== 'STEP-UP') throw new Error('expected STEP-UP');

  const dec = await req('POST', `/api/approvals/${i2.data.record.session}/decision`, { approved: true, reviewer: 'Anant' });
  console.log('5. /api/approvals decision:', dec.status, dec.data.record.resolved, 'transfer=', dec.data.record.response.status);
  if (dec.data.record.resolved !== 'Approved') throw new Error('expected Approved');

  const t1 = await req('POST', '/api/ledger/tamper');
  console.log('6. /api/ledger/tamper:', t1.status, 'corrupt block=', t1.data.corrupt);
  if (t1.data.corrupt === 0) throw new Error('expected tamper detection');

  const t2 = await req('POST', '/api/ledger/restore');
  console.log('7. /api/ledger/restore:', t2.status, 'corrupt=', t2.data.corrupt);
  if (t2.data.corrupt !== 0) throw new Error('expected restored chain');

  const mcp = await req('POST', '/api/mcp', {
    jsonrpc: '2.0',
    id: 99,
    method: 'tools/call',
    params: {
      name: 'slack.post',
      arguments: { channel: '#eng', text: 'AWS: AKIAIOSFODNN7EXAMPLE' },
      _meta: { goal: 'share update', source: 'trusted_user' },
    },
  });
  console.log('8. /api/mcp (DLP BLOCK):', mcp.status, mcp.data.error?.code, mcp.data.error?.message);
  if (mcp.status !== 403) throw new Error('expected 403 from MCP DLP block');

  const dash = await fetch(base + '/dashboard.html');
  const idx = await fetch(base + '/');
  console.log('9. UI routes: / =', idx.status, ', /dashboard.html =', dash.status);
  if (idx.status !== 200 || dash.status !== 200) throw new Error('UI routes failed');

  console.log('\nALL LIVE E2E INTEGRATION CHECKS PASSED!');
} finally {
  server.close();
  process.exit(0);
}
