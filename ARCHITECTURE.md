# AegisMesh — System Architecture & Threat Model

## 1. Overview
**AegisMesh** is a Zero-Trust Runtime Firewall, Taint-Tracker, and Policy Enforcement Gateway that sits transparently between Agentic AI / MCP clients and production tools (`db.query`, `stripe.transfer`, `slack.post`, `http.fetch`, `github.push`).

```mermaid
flowchart LR
  A["AI Agent / MCP Client"] -->|"JSON-RPC 2.0 / HTTP"| B["AegisMesh Edge Proxy"]
  B --> S1["Stage 1: Zod Strict Schema"]
  S1 --> S2["Stage 2: DLP & Entropy Scanner"]
  S2 --> S3["Stage 3: Taint-Flow, SSRF & SQL Policy"]
  S3 --> S4["Stage 4: Gemini 2.5 Flash Semantic Guard"]
  S4 -->|"ALLOW >= 85"| T["Mint Single-Use HMAC Scoped Token & Execute Tool"]
  S4 -->|"STEP-UP 50..84"| H["HITL Approvals Queue"]
  S4 -->|"BLOCK < 50 / Fail-Closed"| X["JSON-RPC -32003 Blocked"]
  S1 -.->|"Append SHA-256 Block"| L["Tamper-Evident Audit Ledger"]
  H -.->|"Approve / Deny"| L
```

## 2. Five Core Design Patterns
1. **Interceptor / Reverse Proxy Pattern (`src/app.ts`):** Decouples security enforcement from agent code. Supports both REST (`POST /api/inspect`) and standard MCP JSON-RPC 2.0 (`POST /api/mcp`).
2. **Chain of Responsibility (`src/engine/pipeline.ts`):** Evaluates cheapest deterministic guards first (`Zod Schema → DLP → Taint/SSRF/SQL → Gemini Semantic Guard`) and short-circuits immediately on `BLOCK`, keeping fast-path latency well under `<15ms`.
3. **Fail-Closed Default:** Unknown tools, unrecognized extra arguments, malformed URLs, or evaluator timeouts deny execution rather than failing open.
4. **Proxy-Side Credential Isolation (`src/engine/tools.ts`):** Agents never hold database/Stripe/Slack secrets. AegisMesh mints a single-use, 30-second HMAC-SHA256 scoped execution token (`aegis_tok_*`) only after passing policy or human step-up approval.
5. **Cryptographic Hash-Chained Audit Ledger (`src/engine/ledger.ts`):** Every inspection and human approval appends a canonical UTF-8 JSON block linked by `SHA-256(block + prev_hash)`. Any historical edit breaks verification at the exact tampered block.

## 3. OWASP LLM Top 10 Mitigation Matrix
| Threat | Attack Vector | AegisMesh Defense |
|---|---|---|
| **LLM01: Prompt Injection** | Malicious instructions embedded in `untrusted_email` / `untrusted_pdf` / `untrusted_web` | Stage 3 Taint-Flow blocks untrusted sources from reaching external sinks + Stage 4 Gemini Semantic Guard (XML delimiter isolation) scores goal drift `<50` → `BLOCK`. |
| **LLM02: Sensitive Info Disclosure** | Agent leaks AWS/Stripe/GitHub keys, JWTs, or Aadhaar/PAN PII via Slack/HTTP | Stage 2 DLP Scanner (regex + Shannon entropy `≥4.3` bits/char) redacts secrets and blocks in `<2ms`. |
| **LLM06: Excessive Agency** | Destructive SQL (`DROP`/`DELETE`), SSRF (`169.254.169.254`/`127.0.0.1`), or large financial transfers | Stage 1 Zod strict schemas + Stage 3 SSRF/SQL rules + configurable HITL Step-Up approval threshold (`$1,000` default). |
