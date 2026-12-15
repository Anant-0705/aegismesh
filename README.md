# AegisMesh — Zero-Trust Runtime Firewall for Agentic AI

**ActTrident AI Hackathon 2026 (Trident Shield) · Round 2 Working Prototype · Team BurgerOS**

AegisMesh is a drop-in Zero-Trust Runtime Firewall, Taint-Tracker, and Policy Enforcement Gateway for LLM & MCP tool-calling agents. Every `Agent → Tool` call passes through a real 4-stage fail-closed security pipeline before a single-use HMAC-SHA256 scoped credential is injected proxy-side.

## Core Capabilities (100% Live Server-Side Engine)
1. **Stage 1 — Strict Zod Schema Validation (`src/engine/schemas.ts`):** Rejects unknown tools, extra arguments, invalid currencies, and non-HTTP(S) URLs.
2. **Stage 2 — Deterministic DLP & Secret Scanner (`src/engine/dlp.ts`):** Regex + Shannon entropy detector (`≥4.3` bits/char) catching AWS Keys, Stripe Keys, GitHub Tokens, JWTs, Aadhaar/PAN, and high-entropy secrets.
3. **Stage 3 — Dynamic Taint-Flow, SSRF & SQL Policy (`src/engine/taint.ts`):** Enforces trust boundaries (`trusted_user` vs `untrusted_*`), outbound domain allowlists, SSRF loopback/metadata blocking (`127.0.0.1`, `169.254.169.254`), destructive SQL blocking, and financial step-up limits.
4. **Stage 4 — Semantic Intent Guard (`src/engine/semantic.ts`):** Scores goal alignment (`0–100`) using **Google Gemini 2.5 Flash** with strict XML delimiter isolation (and deterministic fail-closed fallback when offline).
5. **HITL Step-Up Approvals (`POST /api/approvals/:session/decision`):** Atomic one-time approval injecting a 30-second single-use HMAC scoped token, or session revocation.
6. **SHA-256 Tamper-Evident Audit Ledger (`src/engine/ledger.ts`):** Cryptographically hash-chained ledger with live verification, tamper detection demo, and JSON export.
7. **MCP JSON-RPC 2.0 Gateway (`POST /api/mcp`):** Standard `tools/call` endpoint for external MCP clients.

## Quick Start (1 Command)
```bash
npm install
cp .env.example .env   # Optional: add GEMINI_API_KEY for live Gemini 2.5 Flash Stage 4
npm start
```
Open:
- **Overview:** `http://localhost:3000/`
- **SOC Control Plane & Attack Simulator:** `http://localhost:3000/dashboard.html`

## Live MCP JSON-RPC 2.0 Example
```bash
curl -X POST http://localhost:3000/api/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"db.query","arguments":{"query":"SELECT status FROM customers WHERE id = $1","params":["CUS-1042"]},"_meta":{"goal":"Look up customer CUS-1042","source":"trusted_user"}}}'
```

## Testing & Benchmarks
```bash
npm run build      # TypeScript strict typecheck
npm test           # 24 automated OWASP LLM01/02/06, HITL & SHA-256 security tests
npm run benchmark  # 1,200-call latency & detection benchmark -> BENCHMARKS.md
```
See [ARCHITECTURE.md](./ARCHITECTURE.md) for system design and [BENCHMARKS.md](./BENCHMARKS.md) for measured p50/p95/p99 latency results.

## AI Tools & Open-Source Disclosure
Built with TypeScript, Express, Zod, Vitest, and Google Gemini 2.5 Flash. AI coding assistants were used during development and UI scaffolding; all architecture, security policies, tests, and runtime enforcement logic were reviewed and verified by Team BurgerOS (Anant Singhal, Aaditya Singhal, Satvik Srivastava).
