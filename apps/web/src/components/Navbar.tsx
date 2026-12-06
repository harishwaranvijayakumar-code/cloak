"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { getProxyBaseUrl } from "@/lib/telemetry";

export function Navbar() {
  const pathname = usePathname();
  const [storageLabel, setStorageLabel] = useState("LOCAL LUA");

  useEffect(() => {
    const base = getProxyBaseUrl();
    fetch(`${base}/health`)
      .then((r) => r.json())
      .then((data) => {
        if (data?.storage === "upstash-redis") {
          setStorageLabel("UPSTASH LUA");
        } else {
          setStorageLabel("LOCAL LUA");
        }
      })
      .catch(() => {
        setStorageLabel("OFFLINE");
      });
  }, []);

  return (
    <>
      <div className="top-banner">
        <span>Zero-Trust LLM Boundary Proxy • Atomic Redis Lua Scoped Vault</span>
        <span className="banner-pill">0% Raw PII Leak</span>
      </div>
      <header className="navbar-wrap">
        <div className="navbar-inner">
          <Link href="/" className="brand-mark">
            <span className="brand-glyph">CK</span>
            <span>Cloak</span>
          </Link>

          <nav className="nav-links">
            <Link href="/" className={pathname === "/" ? "active" : ""}>
              Overview
            </Link>
            <a href="#workbench">Live Sandbox</a>
            <a href="#architecture">Vault Engine</a>
            <a href="#detectors">Detectors</a>
            <Link
              href="/control-room"
              className={pathname?.startsWith("/control-room") ? "active" : ""}
            >
              Control Deck
            </Link>
          </nav>

          <div className="nav-actions">
            <span className="storage-badge">{storageLabel}</span>
            <Link href="/control-room" className="btn-primary-light">
              Open Control Deck
            </Link>
          </div>
        </div>
      </header>
    </>
  );
}