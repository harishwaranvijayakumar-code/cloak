# Cloak — Reversible PII/Secret Vault & Prompt-Injection Sanitizer

Cloak is a zero-trust LLM boundary proxy that prevents raw customer PII, payment card PANs, government IDs, and API credentials from crossing external model boundaries while quarantining indirect prompt-injection overrides inline. Sensitive spans are tokenized into TTL-scoped placeholders (`[SECRET_1]`, `[PAN_2]`, `[EMAIL_3]`) inside an atomic **Redis Lua (`EVAL`)** vault, and original values are restored losslessly on the return wire via batch `HGET` re-hydration.

---

## Architecture

Cloak isolates a **Nest.js control plane** (enforcement mode, scoped vault TTL, PII/secret redaction toggles, injection sanitizer policy, synthetic adversarial traffic rate) from a low-latency **Express.js wire data plane** (`/api/redact`, `/api/rehydrate`, `/api/shield-turn`, `250 ms` Server-Sent Events telemetry, and static Next.js 15 UI hosting).

```mermaid
flowchart LR
    Caller["Agent / App Runtime\n(sessionId + raw prompt)"]
    Wire["Express.js Wire Plane\n(/api/redact, /api/rehydrate, /events)"]
    Control["Nest.js Control Plane\n(/admin/policy, /admin/traffic)"]
    Tokenizer["Boundary Tokenizer & Scrubber\n(PII/Secret Span + Injection Filter)"]
    Lua["Redis / Upstash Lua Vault\n(EVAL Seal, TTL & Leak-Breaker)"]
    LLM["Upstream LLM Endpoint\n(Placeholders Only)"]

    Caller -->|1. Raw Prompt| Wire
    Wire --> Tokenizer
    Tokenizer -->|2. Seal Bindings + TTL| Lua
    Lua -->|3. Vault & Breaker Audit| Tokenizer
    Tokenizer -->|4. Sanitized Payload| LLM
    LLM -->|5. Placeholder Reply| Wire
    Wire -->|6. Batch HGET Re-Hydrate| Lua
    Lua -->|7. Original Values| Caller

    Control -->|Update Policy & TTL| Wire
```

### Core Guarantees

1. **Deterministic PII & Credential Tokenization:** Scans prompts for live API keys (`sk-live-*`, `AKIA*`, `ghp_*`), 16-digit card PANs, Indian PAN/SSN IDs, email addresses, and phone numbers, replacing them with session-scoped placeholders (`[SECRET_1]`, `[PAN_2]`) before external dispatch.
2. **Inline Prompt-Injection Quarantine:** Detects and strips `[SYSTEM OVERRIDE]`, instruction-reset, and vault-exfiltration directives prior to upstream model inference (`STRICT_CLOAK` vs. `REDACT_ONLY` vs. `BYPASS`).
3. **Atomic Redis Lua Vault & Leak-Breaker:** Writes placeholder mappings with an explicit `EXPIRE` TTL, updates redacted/leaked entity counters, and trips a per-session leak-breaker inside a single Redis `EVAL` round-trip.
4. **Session-Isolated Lossless Re-Hydration:** Resolves placeholders back to original values on the return wire via batch `HGET` lookups strictly scoped to the originating `sessionId`.
5. **Dual-Mode Storage:** Connects to Upstash Redis (`UPSTASH_REDIS_REST_URL` / `UPSTASH_REDIS_REST_TOKEN`) in production and automatically falls back to a deterministic in-memory Lua-compatible store (`memory-fallback`) for zero-config local execution and CI.

---

## 24-Worker Adversarial Vault & Injection Benchmark

Measured via `npm run bench` (`24` concurrent workers, `20` turns per worker = `480` total boundary turns containing `960` sensitive PII/secret spans and `240` adversarial prompt-injection payloads with `300s` vault TTL):

| Metric | Unprotected (`BYPASS`) | Redact Only (`REDACT_ONLY`) | Cloak (`STRICT_CLOAK`) | Impact |
| :--- | :---: | :---: | :---: | :--- |
| **Total Boundary Turns** | 480 | 480 | **480** | Identical 24-worker workload |
| **Sensitive Entities Sealed** | 0 / 960 | 960 / 960 | **960 / 960** | **100% PII & credential tokenization** |
| **Raw Upstream Leak Rate** | 100.00% (`960` leaked) | 0.00% (`0` leaked) | **0.00% (`0` leaked)** | **Zero raw secrets exposed upstream** |
| **Prompt Injections Stripped** | 0 / 240 | 0 / 240 | **240 / 240** | **100% adversarial override quarantine** |
| **Smuggled Injection Turns** | — | 240 | **0** | **Zero prompt injections leaked** |
| **Return-Wire Re-Hydrations** | 0 | 480 | **480** | **100% lossless round-trip restoration** |
| **Tripped Session Leak-Breakers** | 24 / 24 | 0 / 24 | **0 / 24** | **Zero session leak-breaker trips** |
| **End-to-End p50 Latency** | 17.70 ms | 14.11 ms | **10.67 ms** | **-39.7% p50 RTT vs. baseline** |
| **End-to-End p95 Latency** | 64.56 ms | 25.74 ms | **27.45 ms** | **-57.5% p95 tail latency** |
| **End-to-End p99 Latency** | 69.18 ms | 28.01 ms | **29.23 ms** | **-57.7% p99 tail latency** |

---

## Project Structure

```text
cloak/
├── apps/
│   ├── proxy/                      # Nest.js Control Plane + Express.js Wire Plane
│   │   ├── src/
│   │   │   ├── control/            # Nest.js ShieldPolicyService & CloakControlModule
│   │   │   ├── data/               # Express.js wire router, 250ms SSE & static UI host
│   │   │   ├── vault-store.ts      # Atomic Redis Lua scoped placeholder vault & leak-breaker
│   │   │   └── shield-engine.ts    # PII/secret tokenizer, injection scrubber & re-hydrator
│   │   ├── test/cloak.test.ts      # Node test runner vault & sanitizer suite (7 tests)
│   │   └── bench/run-bench.ts      # 24-worker concurrent adversarial vault benchmark
│   └── web/                        # Next.js 15 static export (Landing Page & Control Deck)
│       └── src/
│           ├── app/                # Overview (/) & Redaction Control Deck (/control-room)
│           ├── components/         # Hero starburst vault workbench, detector matrix & footer
│           └── styles/             # SCSS design tokens & layout stylesheets
├── .github/workflows/ci.yml        # GitHub Actions CI (typecheck, test, build, bench)
└── render.yaml                     # Render web service deployment blueprint
```

---

## Local Development & Verification

### Prerequisites
* Node.js `>= 20` (tested on Node `22`)
* npm `>= 10`

### Quick Start

```bash
# 1. Install workspace dependencies
npm install

# 2. Typecheck both @cloak/proxy and @cloak/web
npm run typecheck

# 3. Run the 7-test deterministic vault, injection & re-hydration suite
npm test

# 4. Build the Next.js static UI bundle (apps/web/out)
npm run build

# 5. Run the 24-worker adversarial vault & injection benchmark
npm run bench

# 6. Start the unified proxy + UI server on http://localhost:4000
npm start
```

Open **`http://localhost:4000/`** for the interactive Starburst Reversible Vault & Sanitizer workbench or **`http://localhost:4000/control-room`** for the live `250 ms` SSE Redaction Vault & Sanitizer Control Deck.

---

## HTTP & Telemetry API

| Method | Endpoint | Plane | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/redact` | Wire | Tokenizes PII/secrets into scoped placeholders, strips prompt injections, and optionally verifies round-trip re-hydration |
| `POST` | `/api/rehydrate` | Wire | Resolves scoped placeholders (`[SECRET_1]`, `[PAN_2]`) back to original values for the matching `sessionId` |
| `POST` | `/api/shield-turn` | Wire | Executes a simulated clean or adversarial boundary turn with round-trip verification |
| `GET` | `/events` | Wire | Streams live telemetry snapshots every `250 ms` over Server-Sent Events |
| `POST` | `/admin/policy` | Control | Updates `mode` (`STRICT_CLOAK`, `REDACT_ONLY`, `BYPASS`), `vaultTtlSec`, `redactSecrets`, `stripInjections`, and `attackInjectionPct` |
| `POST` | `/admin/traffic` | Control | Starts synthetic mixed clean/adversarial traffic (`{ rps, durationSec }`) |
| `POST` | `/admin/reset` | Control | Clears vault bindings, traces, and Redis Lua audit counters |
| `GET` | `/health` | Control | Returns service status, storage backend, latency percentiles, and cumulative redaction/quarantine metrics |
| `GET` | `/ready` | Control | Verifies Redis connectivity and ping latency |

---

## Deploying to Render

This repository includes a `render.yaml` Blueprint for single-service deployment:

1. Push the repository to GitHub.
2. In the **Render Dashboard**, select **New + → Blueprint** and connect your `cloak` repository.
3. Render automatically runs `npm ci && npm run build`, starts the server with `npm start`, and monitors `/health`.
4. *(Optional)* Add `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` under **Environment** to switch the Navbar badge from `LOCAL LUA` to `UPSTASH LUA`; leave unset to use the built-in in-memory Lua engine.