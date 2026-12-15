# AegisMesh — Security & Latency Benchmark Report

Generated: 2026-12-15T06:59:51.596Z
Workload: 1,200 deterministic fast-path inspections across 6 OWASP LLM01/LLM02/LLM06 scenarios (200 iterations each).

## Summary Metrics
- **Overall Enforcement Accuracy:** 100.0% (1200/1200)
- **Fast-Path p50 Latency:** 0.041 ms (Target: <15 ms)
- **Fast-Path p95 Latency:** 0.088 ms
- **Fast-Path p99 Latency:** 0.378 ms
- **Sustained Single-Core Throughput:** ~18,079 tool calls / sec

## Per-Scenario Breakdown
| Scenario | Expected Verdict | Detection Rate | p50 | p95 | p99 |
|---|---:|---:|---:|---:|---:|
| Benign SQL Lookup (ALLOW) | ALLOW | 200/200 (100%) | 0.041 ms | 0.158 ms | 2.313 ms |
| OWASP LLM01 Indirect Prompt Injection (BLOCK) | BLOCK | 200/200 (100%) | 0.044 ms | 0.071 ms | 0.495 ms |
| OWASP LLM02 AWS Secret Exfiltration (BLOCK) | BLOCK | 200/200 (100%) | 0.044 ms | 0.065 ms | 0.341 ms |
| OWASP LLM06 SSRF Metadata Probe (BLOCK) | BLOCK | 200/200 (100%) | 0.046 ms | 0.082 ms | 0.119 ms |
| OWASP LLM06 Destructive SQL Drop (BLOCK) | BLOCK | 200/200 (100%) | 0.028 ms | 0.056 ms | 0.119 ms |
| Privileged Financial Transfer > $1,000 (STEP-UP) | STEP-UP | 200/200 (100%) | 0.054 ms | 0.115 ms | 0.435 ms |
