# Cloak · [Try Cloak](https://cloak-3yp2.onrender.com)

[![Cloak CI](https://img.shields.io/github/actions/workflow/status/harishwaranvijayakumar-code/cloak/ci.yml?style=for-the-badge&label=Cloak%20CI)](https://github.com/harishwaranvijayakumar-code/cloak/actions/workflows/ci.yml)
[![Node.js](https://img.shields.io/badge/Node.js-22-339933?style=for-the-badge&logo=nodedotjs&logoColor=white)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Control Plane](https://img.shields.io/badge/Control%20Plane-Nest.js-E0234E?style=for-the-badge&logo=nestjs&logoColor=white)](https://nestjs.com/)
[![Wire Plane](https://img.shields.io/badge/Wire%20Plane-Express-000000?style=for-the-badge&logo=express&logoColor=white)](https://expressjs.com/)
[![Control Deck](https://img.shields.io/badge/Control%20Deck-Next.js%2015-000000?style=for-the-badge&logo=nextdotjs&logoColor=white)](https://nextjs.org/)
[![State](https://img.shields.io/badge/State-Upstash%20Redis%20Lua-00E9A3?style=for-the-badge&logo=redis&logoColor=black)](https://upstash.com/)

**Cloak** is a zero-trust LLM boundary proxy that prevents raw customer PII, payment card PANs, government IDs, and API credentials from crossing external model boundaries while quarantining indirect prompt-injection overrides inline. Sensitive spans are tokenized into TTL-scoped placeholders (`[SECRET_1]`, `[PAN_2]`, `[EMAIL_3]`) inside an atomic **Redis Lua (`EVAL`)** vault, and original values are restored losslessly on the return wire via batch `HGET` re-hydration.

> **Interactive Control Deck:** Try the Starburst Reversible Vault & Sanitizer workbench at `https://cloak-3yp2.onrender.com/` or monitor live `250 ms` Server-Sent Events redaction and injection quarantine telemetry at `https://cloak-3yp2.onrender.com/control-room`.

---

## 1. Problem Formulation: Upstream PII Exposure & Prompt-Injection Overrides

When autonomous agents or LLM-backed applications forward unredacted user prompts and retrieved context to external model endpoints, two security boundaries fail simultaneously:

1. **Irreversible Credential & PII Leakage:** Raw API keys (`sk-live-*`, `AKIA*`, `ghp_*`), payment card PANs, national IDs, and contact details leave the trust perimeter in plaintext—exposing sensitive records to third-party inference logs and model telemetry.
2. **Indirect Prompt-Injection Hijacking:** Untrusted documents or user inputs embedding `[SYSTEM OVERRIDE]`, instruction-reset, or vault-exfiltration directives can subvert downstream model behavior unless scrubbed before external dispatch, while naive permanent redaction breaks downstream application logic that expects real values back on the return wire.

Cloak resolves both hazards at the reverse-proxy boundary by replacing sensitive spans with session-scoped placeholders (`[SECRET_1]`, `[PAN_2]`), stripping adversarial overrides inline, and losslessly re-hydrating authorized responses on return.

---

## 2. Core Guarantees & Vault Security Model

Cloak enforces five core guarantees across every boundary turn:

* **Deterministic PII & Credential Tokenization:** Scans prompts for live API keys (`sk-live-*`, `AKIA*`, `ghp_*`), 16-digit card PANs, Indian PAN/SSN IDs, email addresses, and phone numbers, replacing them with session-scoped placeholders (`[SECRET_1]`, `[PAN_2]`) before external dispatch.
* **Inline Prompt-Injection Quarantine:** Detects and strips `[SYSTEM OVERRIDE]`, instruction-reset, and vault-exfiltration directives prior to upstream model inference across `STRICT_CLOAK`, `REDACT_ONLY`, and `BYPASS` enforcement modes.
* **Atomic Redis Lua Vault & Leak-Breaker:** Writes placeholder mappings with an explicit `EXPIRE` TTL, updates redacted and leaked entity counters, and trips a per-session leak-breaker inside a single Redis `EVAL` round-trip.
* **Session-Isolated Lossless Re-Hydration:** Resolves placeholders back to original values on the return wire via batch `HGET` lookups strictly scoped to the originating `sessionId`.
* **Dual-Mode Storage:** Connects to Upstash Redis (`UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN`) in production and automatically falls back to a deterministic in-memory Lua-compatible store (`memory-fallback`) for zero-config local execution and CI.

---

## 3. System Architecture & Repository Layout

Cloak isolates a **Nest.js control plane** (enforcement mode, scoped vault TTL, PII/secret redaction toggles, injection sanitizer policy, and synthetic adversarial traffic rate) from a low-latency **Express.js wire data plane** (`POST /api/redact`, `POST /api/rehydrate`, `POST /api/shield-turn`, `250 ms` Server-Sent Events at `GET /events`, and static Next.js 15 UI hosting).

```mermaid
flowchart TD
    Caller["Agent / App Runtime<br/>(sessionId + Raw Prompt)"] -->|"1. Outbound Prompt"| Wire["Express.js Wire Plane<br/>(/api/redact · /api/rehydrate · /events)"]
    Control["Nest.js Control Plane<br/>(/admin/policy · /admin/traffic)"] -->|"Policy & Vault TTL"| Wire
    Wire --> Tokenizer["Boundary Tokenizer & Scrubber<br/>(PII/Secret Span + Injection Filter)"]
    Tokenizer <-->|"2. Atomic EVAL Seal & Leak-Breaker"| Lua[("Redis / Upstash Lua Vault<br/>(TTL-Scoped Session Bindings)")]
    Tokenizer -->|"3. Placeholders Only"| LLM["Upstream LLM Endpoint<br/>([SECRET_1] · [PAN_2] · [EMAIL_3])"]
    LLM -->|"4. Placeholder Reply"| Rehydrate["Batch HGET Re-Hydrator<br/>(Session-Scoped Restoration)"]
    Lua -.->|"Vault Lookup"| Rehydrate
    Rehydrate -->|"5. Lossless Restored Response"| Output["Caller Application<br/>(Zero Raw Secrets Exposed Upstream)"]
```

### Repository Layout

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

## 4. 24-Worker Adversarial Vault & Injection Benchmark

Measured via `npm run bench` across **24 concurrent workers** executing **20 turns per worker** (`480` total boundary turns containing `960` sensitive PII/secret spans and `240` adversarial prompt-injection payloads with a `300 s` vault TTL):

| Metric | Unprotected (`BYPASS`) | Redact Only (`REDACT_ONLY`) | Cloak (`STRICT_CLOAK`) | Impact |
| :--- | :---: | :---: | :---: | :--- |
| **Total Boundary Turns** | `480` | `480` | **`480`** | Identical 24-worker workload |
| **Sensitive Entities Sealed** | `0 / 960` | `960 / 960` | **`960 / 960`** | **`100%` PII & credential tokenization** |
| **Raw Upstream Leak Rate** | `100.00%` (`960` leaked) | `0.00%` (`0` leaked) | **`0.00%` (`0` leaked)** | **Zero raw secrets exposed upstream** |
| **Prompt Injections Stripped** | `0 / 240` | `0 / 240` | **`240 / 240`** | **`100%` adversarial override quarantine** |
| **Smuggled Injection Turns** | `—` | `240` | **`0`** | **Zero prompt injections leaked** |
| **Return-Wire Re-Hydrations** | `0` | `480` | **`480`** | **`100%` lossless round-trip restoration** |
| **Tripped Session Leak-Breakers** | `24 / 24` | `0 / 24` | **`0 / 24`** | **Zero session leak-breaker trips** |
| **End-to-End p50 Latency** | `17.70 ms` | `14.11 ms` | **`10.67 ms`** | **`-39.7%` p50 RTT vs. baseline** |
| **End-to-End p95 Latency** | `64.56 ms` | `25.74 ms` | **`27.45 ms`** | **`-57.5%` p95 tail latency** |
| **End-to-End p99 Latency** | `69.18 ms` | `28.01 ms` | **`29.23 ms`** | **`-57.7%` p99 tail latency** |

### Empirical Takeaways
* **Zero Leaked Secrets & Zero Smuggled Prompt Injections:** Cloak sealed all `960` sensitive PII/secret spans (`0.00%` upstream leak rate vs. `100.00%` under `BYPASS`), quarantined all `240` adversarial prompt-injection payloads (`0` smuggled turns vs. `240` under `REDACT_ONLY`), and restored `100%` (`480 / 480`) of return-wire responses losslessly.
* **57.7% Lower `p99` Tail Latency:** Deterministic span tokenization and single-roundtrip Redis Lua vault operations cut `p99` latency from `69.18 ms` to `29.23 ms` (`p50` down `39.7%` from `17.70 ms` to `10.67 ms`).

---

## 5. HTTP & Telemetry API

Cloak exposes redaction, re-hydration, simulation, policy control, telemetry, and health endpoints across the Express wire plane and Nest.js control plane:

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

## 6. Local Development & Render Deployment

### Prerequisites & Quick Start

Requires Node.js `>= 20` (tested on Node `22`) and npm `>= 10`.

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

Open `http://localhost:4000/` for the interactive Starburst Reversible Vault & Sanitizer workbench or `http://localhost:4000/control-room` for the live `250 ms` SSE Redaction Vault & Sanitizer Control Deck.

### Deploying to Render

This repository includes a `render.yaml` Blueprint for single-service deployment on Render:

1. Push the repository to GitHub.
2. In the **Render Dashboard**, select **New + -> Blueprint** and connect your `cloak` repository.
3. Render automatically runs `npm ci && npm run build`, starts the server with `npm start`, and monitors `/health`.
4. Optionally add `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` under **Environment** to switch the Navbar badge from `LOCAL LUA` to `UPSTASH LUA`; leave unset to use the built-in in-memory Lua engine.
