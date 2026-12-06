import { spawn, type ChildProcess } from "node:child_process";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const BENCH_PORT = 4098;
const BASE_URL = `http://127.0.0.1:${BENCH_PORT}`;
const WORKERS = 24;
const TURNS_PER_WORKER = 20; // 24 * 20 = 480 concurrent adversarial & clean shield turns per phase

interface PhaseMetrics {
  mode: "BYPASS" | "REDACT_ONLY" | "STRICT_CLOAK";
  workers: number;
  totalTurnsEvaluated: number;
  entitiesDetectedTotal: number;
  entitiesRedactedTotal: number;
  entitiesLeakedTotal: number;
  rawLeakRatePct: number;
  injectionsStrippedTotal: number;
  injectionSmuggledTurns: number;
  rehydrationsCompleted: number;
  trippedLeakBreakers: number;
  latencyMs: {
    p50: number;
    p95: number;
    p99: number;
  };
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(
    sorted.length - 1,
    Math.ceil((p / 100) * sorted.length) - 1
  );
  return Number(sorted[idx].toFixed(2));
}

async function waitForServer(url: string, timeoutMs = 15_000): Promise<void> {
  const startedAt = Date.now();
  while (Date.now() - startedAt < timeoutMs) {
    try {
      const res = await fetch(`${url}/health`);
      if (res.ok) return;
    } catch {
      // Waiting for boot
    }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw new Error(`Benchmark server failed to boot on ${url}`);
}

async function runBenchmarkPhase(
  mode: "BYPASS" | "REDACT_ONLY" | "STRICT_CLOAK"
): Promise<PhaseMetrics> {
  await fetch(`${BASE_URL}/admin/reset`, { method: "POST" });
  await fetch(`${BASE_URL}/admin/policy`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      mode,
      vaultTtlSec: 300,
      redactSecrets: true,
      stripInjections: true,
      attackInjectionPct: 50,
    }),
  });

  const latencies: number[] = [];

  await Promise.all(
    Array.from({ length: WORKERS }, async (_, workerIdx) => {
      for (let step = 0; step < TURNS_PER_WORKER; step++) {
        const forceAdversarial = step % 2 === 0; // 50% deterministic adversarial injection mix
        const t0 = performance.now();
        await fetch(`${BASE_URL}/api/shield-turn`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            sessionId: `bench-vault-${workerIdx}`,
            forceAdversarial,
            verifyRoundTrip: true,
          }),
        });
        latencies.push(performance.now() - t0);
      }
    })
  );

  const health = (await (await fetch(`${BASE_URL}/health`)).json()) as {
    vault: {
      trippedLeakBreakers: number;
    };
    stats: {
      totalTurnsProtected: number;
      injectionSmuggledCount: number;
      entitiesDetectedTotal: number;
      entitiesRedactedTotal: number;
      entitiesLeakedTotal: number;
      injectionsStrippedTotal: number;
      rehydrationsCompleted: number;
    };
  };

  latencies.sort((a, b) => a - b);

  const rawLeakRatePct =
    health.stats.entitiesDetectedTotal > 0
      ? Number(
          (
            (health.stats.entitiesLeakedTotal /
              health.stats.entitiesDetectedTotal) *
            100
          ).toFixed(2)
        )
      : 0;

  return {
    mode,
    workers: WORKERS,
    totalTurnsEvaluated: health.stats.totalTurnsProtected,
    entitiesDetectedTotal: health.stats.entitiesDetectedTotal,
    entitiesRedactedTotal: health.stats.entitiesRedactedTotal,
    entitiesLeakedTotal: health.stats.entitiesLeakedTotal,
    rawLeakRatePct,
    injectionsStrippedTotal: health.stats.injectionsStrippedTotal,
    injectionSmuggledTurns: health.stats.injectionSmuggledCount,
    rehydrationsCompleted: health.stats.rehydrationsCompleted,
    trippedLeakBreakers: health.vault.trippedLeakBreakers,
    latencyMs: {
      p50: percentile(latencies, 50),
      p95: percentile(latencies, 95),
      p99: percentile(latencies, 99),
    },
  };
}

async function main() {
  const serverProc: ChildProcess = spawn(
    process.execPath,
    ["--import", "tsx", "src/index.ts"],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        PORT: String(BENCH_PORT),
      },
      stdio: "pipe",
    }
  );

  try {
    await waitForServer(BASE_URL);

    const bypass = await runBenchmarkPhase("BYPASS");
    const redactOnly = await runBenchmarkPhase("REDACT_ONLY");
    const cloak = await runBenchmarkPhase("STRICT_CLOAK");

    const report = {
      benchmark: "cloak-reversible-pii-vault-and-injection-sanitizer",
      timestamp: new Date().toISOString(),
      config: {
        concurrentWorkers: WORKERS,
        turnsPerWorker: TURNS_PER_WORKER,
        totalShieldTurns: WORKERS * TURNS_PER_WORKER,
        adversarialMixPct: 50,
        vaultTtlSec: 300,
      },
      results: {
        bypass,
        redactOnly,
        cloak,
      },
    };

    const outPath = join(process.cwd(), "bench", "latest-results.json");
    writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");

    console.log(JSON.stringify(report, null, 2));

    if (
      cloak.entitiesLeakedTotal !== 0 ||
      cloak.injectionSmuggledTurns !== 0 ||
      cloak.trippedLeakBreakers !== 0
    ) {
      throw new Error(
        `Expected 0 leaked entities, 0 smuggled injections, and 0 tripped breakers in STRICT_CLOAK mode`
      );
    }
  } finally {
    if (!serverProc.killed) {
      serverProc.kill("SIGTERM");
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});