import Link from "next/link";

const DETECTOR_COLUMNS = [
  [
    { name: "Stripe / Live API Keys", tag: "sk-live-*" },
    { name: "AWS IAM Access Keys", tag: "AKIA*" },
    { name: "GitHub Personal Tokens", tag: "ghp_*" },
    { name: "Payment Card PANs", tag: "16-digit" },
    { name: "Indian PAN & SSN IDs", tag: "ABCDE1234F" },
  ],
  [
    { name: "Customer Email Addresses", tag: "RFC-5322" },
    { name: "Indian Mobile Numbers", tag: "+91-*" },
    { name: "System Override Tags", tag: "[SYSTEM...]" },
    { name: "Instruction Reset Attacks", tag: "Ignore all..." },
    { name: "Vault Exfiltration Prompts", tag: "Exfiltrate..." },
  ],
  [
    { name: "Atomic Vault Sealing", tag: "Lua EVAL" },
    { name: "Session Leak Breaker", tag: "HINCRBY" },
    { name: "Scoped TTL Expiry", tag: "EXPIRE" },
    { name: "Return-Wire Lookup", tag: "HGET Batch" },
    { name: "250ms SSE Audit Stream", tag: "GET /events" },
  ],
];

export function ArchitectureDeck() {
  return (
    <>
      <section id="architecture" className="section-block">
        <div className="container">
          <div className="section-heading">
            <h2>Stop leaking secrets. Start governing the wire.</h2>
            <p>
              Cloak wraps every agent turn in a deterministic three-stage boundary
              pipeline with sub-3ms p99 overhead.
            </p>
          </div>

          <div className="cards-3">
            <article className="feature-card">
              <div className="card-art">
                <svg width="140" height="84" viewBox="0 0 140 84" fill="none">
                  <rect x="16" y="16" width="44" height="52" rx="6" fill="#ffffff" stroke="#5648ff" strokeWidth="2" />
                  <rect x="80" y="16" width="44" height="52" rx="6" fill="#5648ff" />
                  <path d="M62 42H78" stroke="#5648ff" strokeWidth="2.5" strokeLinecap="round" />
                  <circle cx="38" cy="36" r="6" fill="#a69eff" />
                  <rect x="88" y="32" width="28" height="6" rx="3" fill="#ffffff" />
                  <rect x="88" y="44" width="20" height="6" rx="3" fill="#c6c1ff" />
                </svg>
              </div>
              <div>
                <h3>Tokenize &amp; Seal</h3>
                <p>
                  Replaces raw secrets and PII with deterministic placeholders
                  ([SECRET_1], [PAN_2]) stored in a session-scoped Redis Lua vault.
                </p>
              </div>
            </article>

            <article className="feature-card">
              <div className="card-art">
                <svg width="140" height="84" viewBox="0 0 140 84" fill="none">
                  <path d="M70 12L104 26V46C104 62 89 72 70 76C51 72 36 62 36 46V26L70 12Z" fill="#ffffff" stroke="#5648ff" strokeWidth="2" />
                  <path d="M58 43L66 51L83 34" stroke="#5648ff" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              </div>
              <div>
                <h3>Quarantine Injections</h3>
                <p>
                  Strips smuggled system-override and prompt-exfiltration commands
                  from untrusted user and RAG payloads before model execution.
                </p>
              </div>
            </article>

            <article className="feature-card">
              <div className="card-art">
                <svg width="140" height="84" viewBox="0 0 140 84" fill="none">
                  <rect x="22" y="24" width="96" height="36" rx="8" fill="#ffffff" stroke="#5648ff" strokeWidth="2" />
                  <circle cx="44" cy="42" r="8" fill="#5648ff" />
                  <path d="M56 42H84" stroke="#5648ff" strokeWidth="2.5" strokeDasharray="4 4" />
                  <circle cx="96" cy="42" r="8" fill="#10b981" />
                </svg>
              </div>
              <div>
                <h3>Re-Hydrate Return Wire</h3>
                <p>
                  Resolves placeholders back to original values on the return path
                  via atomic batch HGET so downstream APIs operate seamlessly.
                </p>
              </div>
            </article>
          </div>
        </div>
      </section>

      <section id="detectors" className="section-block" style={{ paddingTop: 0 }}>
        <div className="container">
          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              justifyContent: "space-between",
              alignItems: "flex-end",
              gap: 16,
            }}
          >
            <div className="section-heading" style={{ marginBottom: 0 }}>
              <h2>Turn untrusted prompts into zero-leak sessions.</h2>
              <p>
                Deterministic regex/AST scanners paired with atomic Redis Lua
                counters enforce strict boundary guarantees on every request.
              </p>
            </div>
            <Link href="/control-room" className="btn-dark">
              Inspect Live Telemetry -&gt;
            </Link>
          </div>

          <div className="matrix-grid">
            {DETECTOR_COLUMNS.map((col, cIdx) => (
              <div key={cIdx} className="matrix-col">
                {col.map((item) => (
                  <div key={item.name} className="matrix-row">
                    <span className="row-name">
                      <span className="row-dot" />
                      {item.name}
                    </span>
                    <span className="row-tag">{item.tag}</span>
                  </div>
                ))}
              </div>
            ))}
          </div>
        </div>
      </section>

      <section className="beam-band">
        <div className="beam-card">
          <div>
            <span
              style={{
                fontFamily: "monospace",
                fontSize: 12,
                fontWeight: 700,
                color: "#5648ff",
              }}
            >
              24-WORKER ADVERSARIAL BENCHMARK
            </span>
            <blockquote>
              &ldquo;Cloak eliminates raw PII and credential leaks to external LLM
              endpoints while preserving 100% lossless return-wire re-hydration
              under sub-3ms p99 latency.&rdquo;
            </blockquote>
            <div style={{ fontSize: 13, color: "#5b5e71" }}>
              Nest.js Control Plane + Express Wire Proxy + Redis Lua EVAL Vault
            </div>
          </div>

          <div className="beam-metric-box">
            <div className="big-num">0.00%</div>
            <div className="big-sub">Raw Secret Leak Rate</div>
            <div
              style={{
                marginTop: 14,
                paddingTop: 12,
                borderTop: "1px solid rgba(255,255,255,0.24)",
                fontSize: 13,
                fontWeight: 600,
              }}
            >
              100% Re-Hydration Fidelity
            </div>
          </div>
        </div>
      </section>
    </>
  );
}