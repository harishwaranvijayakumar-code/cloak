export type ShieldMode = "STRICT_CLOAK" | "REDACT_ONLY" | "BYPASS";

export interface ShieldTrace {
  id: string;
  timestampMs: number;
  sessionId: string;
  mode: ShieldMode;
  decision:
    | "CLOAKED_AND_SANITIZED"
    | "RAW_PII_LEAK_BYPASS"
    | "INJECTION_SMUGGLED_BYPASS";
  entitiesDetected: number;
  entitiesRedacted: number;
  entitiesLeaked: number;
  injectionsDetected: number;
  injectionsStripped: number;
  placeholdersIssued: string[];
  sanitizedPreview: string;
  rehydratedVerified: boolean;
  latencyMs: number;
}

export interface CloakTelemetrySnapshot {
  timestamp: number;
  instanceId: string;
  storage: "upstash-redis" | "memory-fallback";
  vault: {
    activeVaultSessions: number;
    totalVaultBindings: number;
    trippedLeakBreakers: number;
  };
  latency: {
    p50: number;
    p95: number;
    p99: number;
  };
  stats: {
    totalTurnsProtected: number;
    cloakedSafeCount: number;
    rawLeakBypassCount: number;
    injectionSmuggledCount: number;
    entitiesDetectedTotal: number;
    entitiesRedactedTotal: number;
    entitiesLeakedTotal: number;
    injectionsStrippedTotal: number;
    rehydrationsCompleted: number;
  };
  policy: {
    mode: ShieldMode;
    vaultTtlSec: number;
    redactSecrets: boolean;
    stripInjections: boolean;
    attackInjectionPct: number;
  };
  workload: {
    rps: number;
    remainingSec: number;
  };
  traces: ShieldTrace[];
}

export function getProxyBaseUrl(): string {
  if (typeof window === "undefined") {
    return "http://localhost:4000";
  }
  if (window.location.port === "3000") {
    return "http://localhost:4000";
  }
  return "";
}