import Link from "next/link";

export function Footer() {
  return (
    <footer className="footer-obsidian">
      <div className="container footer-grid">
        <div>
          <div className="brand-mark" style={{ marginBottom: 12 }}>
            <span className="brand-glyph">CK</span>
            <span>Cloak</span>
          </div>
          <p style={{ fontSize: 13, color: "#9c9fb4", maxWidth: 280 }}>
            Reversible PII/Secret Vault &amp; Prompt-Injection Sanitizer for
            production agentic pipelines.
          </p>
        </div>

        <div>
          <h4>Wire Planes</h4>
          <ul>
            <li>POST /api/redact</li>
            <li>POST /api/rehydrate</li>
            <li>POST /api/shield-turn</li>
            <li>GET /events (250ms SSE)</li>
          </ul>
        </div>

        <div>
          <h4>Control Plane</h4>
          <ul>
            <li>POST /admin/policy</li>
            <li>POST /admin/traffic</li>
            <li>GET /health</li>
            <li>GET /ready</li>
          </ul>
        </div>

        <div>
          <h4>Navigation</h4>
          <ul>
            <li>
              <Link href="/">Overview &amp; Sandbox</Link>
            </li>
            <li>
              <Link href="/control-room">Live Control Deck</Link>
            </li>
          </ul>
        </div>
      </div>
    </footer>
  );
}