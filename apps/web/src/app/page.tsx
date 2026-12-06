import Link from "next/link";
import { ArchitectureDeck } from "@/components/ArchitectureDeck";
import { HeroVaultWorkbench } from "@/components/HeroVaultWorkbench";

export default function HomePage() {
  return (
    <>
      <section className="hero-band">
        <div className="container hero-split">
          <div>
            <div className="hero-eyebrow">ZERO-TRUST AI BOUNDARY PROXY</div>
            <h1 className="hero-title">
              The safe way to run agentic workflows.
            </h1>
          </div>

          <div>
            <p className="hero-subtitle">
              Cloak tokenizes API keys, PANs, and PII into TTL-scoped Redis Lua
              placeholders, strips prompt-injection overrides inline, and
              re-hydrates responses on the return wire.
            </p>
            <div className="hero-cta-row">
              <Link href="/control-room" className="btn-dark">
                Open Control Deck
              </Link>
              <a href="#workbench" className="btn-ghost-hero">
                Test Live Sanitizer
              </a>
            </div>
          </div>
        </div>
      </section>

      <HeroVaultWorkbench />
      <ArchitectureDeck />

      <section className="bottom-cta">
        <div className="container">
          <h2>Go Zero-Leak.</h2>
          <p>
            Launch the live 250ms SSE Control Deck to toggle STRICT_CLOAK vs.
            BYPASS modes and watch the Redis Lua leak-breaker in real time.
          </p>
          <Link href="/control-room" className="btn-primary-light">
            Launch Cloak Control Deck
          </Link>
        </div>
      </section>
    </>
  );
}