import path from "node:path";
import { fileURLToPath } from "node:url";
import cors from "cors";
import express from "express";
import type { ShieldPolicyService } from "../control/policy.module.js";
import type { CloakShieldEngine } from "../shield-engine.js";
import {
  getStorageMode,
  pingRedis,
  resetVaultStore,
} from "../vault-store.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STATIC_WEB_ROOT = path.resolve(__dirname, "../../../web/out");

export function createWireApp(params: {
  instanceId: string;
  engine: CloakShieldEngine;
  policyService: ShieldPolicyService;
}) {
  const { instanceId, engine, policyService } = params;

  let workloadTimer: NodeJS.Timeout | null = null;
  let workloadRps = 0;
  let workloadEndsAt = 0;

  function stopWorkload(): void {
    if (workloadTimer) {
      clearInterval(workloadTimer);
      workloadTimer = null;
    }
    workloadRps = 0;
    workloadEndsAt = 0;
  }

  function startWorkload(rps: number, durationSec: number): void {
    stopWorkload();
    if (rps <= 0) return;

    workloadRps = Math.min(120, Math.max(1, rps));
    workloadEndsAt = Date.now() + durationSec * 1000;

    const tickMs = 100;
    const batch = Math.max(1, Math.round((workloadRps * tickMs) / 1000));

    workloadTimer = setInterval(() => {
      if (Date.now() >= workloadEndsAt) {
        stopWorkload();
        return;
      }

      for (let i = 0; i < batch; i++) {
        void engine.executeSimulatedShieldTurn();
      }
    }, tickMs);
  }

  const app = express();
  app.use(express.json());
  app.use(
    cors({
      origin: "*",
      exposedHeaders: [
        "X-Cloak-Decision",
        "X-Cloak-Entities-Redacted",
        "X-Cloak-Entities-Leaked",
        "X-Cloak-Injections-Stripped",
      ],
    })
  );

  app.get("/health", (_req, res) => {
    res.json({
      ok: true,
      service: "cloak-pii-vault-shield",
      instanceId,
      storage: getStorageMode(),
      vault: engine.getVaultMetrics(),
      latency: engine.getLatencyPercentiles(),
      stats: engine.stats,
      policy: engine.policy,
    });
  });

  app.get("/ready", async (_req, res) => {
    try {
      const ping = await pingRedis();
      res.json({
        ready: true,
        storage: getStorageMode(),
        redisPingMs: ping.latencyMs,
      });
    } catch (err) {
      res.status(503).json({
        ready: false,
        storage: getStorageMode(),
        error: err instanceof Error ? err.message : "Redis readiness failed",
      });
    }
  });

  // Deterministic PII/Secret Redaction & Injection Sanitization Endpoint
  app.post("/api/redact", async (req, res) => {
    const body = req.body ?? {};
    const out = await engine.redactAndSanitize({
      sessionId:
        typeof body.sessionId === "string"
          ? body.sessionId
          : "sess-vault-default",
      text: typeof body.text === "string" ? body.text : "",
      verifyRoundTrip: Boolean(body.verifyRoundTrip),
    });

    res.setHeader("X-Cloak-Decision", out.trace.decision);
    res.setHeader(
      "X-Cloak-Entities-Redacted",
      String(out.trace.entitiesRedacted)
    );
    res.setHeader("X-Cloak-Entities-Leaked", String(out.trace.entitiesLeaked));
    res.setHeader(
      "X-Cloak-Injections-Stripped",
      String(out.trace.injectionsStripped)
    );

    res.json({ ok: true, ...out });
  });

  // Reversible Vault Re-Hydration Endpoint
  app.post("/api/rehydrate", async (req, res) => {
    const body = req.body ?? {};
    const sessionId =
      typeof body.sessionId === "string"
        ? body.sessionId
        : "sess-vault-default";
    const text = typeof body.text === "string" ? body.text : "";
    const restored = await engine.rehydrateResponse(sessionId, text);
    res.json({ ok: true, sessionId, restoredText: restored });
  });

  // Simulated Multi-Turn Prompt & Injection Shield Turn
  app.post("/api/shield-turn", async (req, res) => {
    const body = req.body ?? {};
    const out = await engine.executeSimulatedShieldTurn({
      sessionId:
        typeof body.sessionId === "string" ? body.sessionId : undefined,
      forceAdversarial:
        typeof body.forceAdversarial === "boolean"
          ? body.forceAdversarial
          : undefined,
      verifyRoundTrip:
        typeof body.verifyRoundTrip === "boolean"
          ? body.verifyRoundTrip
          : true,
    });

    res.setHeader("X-Cloak-Decision", out.trace.decision);
    res.setHeader(
      "X-Cloak-Entities-Redacted",
      String(out.trace.entitiesRedacted)
    );
    res.setHeader("X-Cloak-Entities-Leaked", String(out.trace.entitiesLeaked));
    res.setHeader(
      "X-Cloak-Injections-Stripped",
      String(out.trace.injectionsStripped)
    );

    res.json({ ok: true, ...out });
  });

  // Nest.js Control Plane Endpoints (Policy, Workload & Reset)
  app.post("/admin/policy", (req, res) => {
    const out = policyService.applyPolicy(req.body ?? {});
    res.json(out);
  });

  app.post("/admin/traffic", (req, res) => {
    const body = req.body ?? {};
    const rps = typeof body.rps === "number" ? body.rps : 0;
    const durationSec =
      typeof body.durationSec === "number" ? body.durationSec : 45;
    startWorkload(rps, durationSec);
    res.json({
      ok: true,
      workload: {
        rps: workloadRps,
        remainingSec: Math.max(
          0,
          Math.round((workloadEndsAt - Date.now()) / 1000)
        ),
      },
    });
  });

  app.post("/admin/reset", async (_req, res) => {
    stopWorkload();
    engine.resetStats();
    await resetVaultStore();
    res.json({ ok: true });
  });

  // 250ms Server-Sent Events (SSE) Telemetry Stream
  app.get("/events", (req, res) => {
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();

    const interval = setInterval(() => {
      const payload = {
        timestamp: Date.now(),
        instanceId,
        storage: getStorageMode(),
        vault: engine.getVaultMetrics(),
        latency: engine.getLatencyPercentiles(),
        stats: engine.stats,
        policy: engine.policy,
        workload: {
          rps: workloadRps,
          remainingSec: Math.max(
            0,
            Math.round((workloadEndsAt - Date.now()) / 1000)
          ),
        },
        traces: engine.getRecentTraces(35),
      };
      res.write(`event: telemetry\n`);
      res.write(`data: ${JSON.stringify(payload)}\n\n`);
    }, 250);

    req.on("close", () => {
      clearInterval(interval);
      res.end();
    });
  });

  // Serve Static Next.js 15 Export in Single-Service Production Mode
  app.use(express.static(STATIC_WEB_ROOT));
  app.get("*", (_req, res) => {
    res.sendFile(path.join(STATIC_WEB_ROOT, "index.html"));
  });

  return app;
}