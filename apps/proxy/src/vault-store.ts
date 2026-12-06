import { Redis } from "@upstash/redis";

export interface VaultEntry {
  placeholder: string;
  originalValue: string;
  category: "API_KEY" | "PAN_CARD" | "EMAIL" | "GOV_ID" | "PHONE";
}

export interface VaultAuditSnapshot {
  sessionId: string;
  storedBindings: number;
  redactedCount: number;
  leakedCount: number;
  injectionsStripped: number;
  breakerTripped: boolean;
}

const VAULT_BINDINGS_PREFIX = "cloak:vault:";
const VAULT_AUDIT_PREFIX = "cloak:audit:";
const MAX_LEAKS_BEFORE_BREAKER = 2;

// Atomic Redis Lua Script: stores session-scoped placeholder -> raw secret bindings
// with an explicit TTL, records redacted vs. leaked sensitive items, and trips the
// session leak-breaker if unredacted secrets slip through in BYPASS mode.
const SEAL_AND_AUDIT_VAULT_LUA = `
local vaultKey = KEYS[1]
local auditKey = KEYS[2]

local ttl = tonumber(ARGV[1])
local redactedDelta = tonumber(ARGV[2])
local leakedDelta = tonumber(ARGV[3])
local injectionDelta = tonumber(ARGV[4])
local maxLeaks = tonumber(ARGV[5])
local pairCount = tonumber(ARGV[6])

for i = 0, pairCount - 1 do
  local placeholder = ARGV[7 + (i * 2)]
  local rawVal = ARGV[8 + (i * 2)]
  redis.call("HSET", vaultKey, placeholder, rawVal)
end

if pairCount > 0 then
  redis.call("EXPIRE", vaultKey, ttl)
end

local storedBindings = tonumber(redis.call("HLEN", vaultKey) or "0")
local redactedTotal = redis.call("HINCRBY", auditKey, "redactedCount", redactedDelta)
local leakedTotal = redis.call("HINCRBY", auditKey, "leakedCount", leakedDelta)
local injectionsTotal = redis.call("HINCRBY", auditKey, "injectionsStripped", injectionDelta)

local tripped = 0
if leakedTotal >= maxLeaks then
  tripped = 1
end

redis.call("HSET", auditKey, "breakerTripped", tostring(tripped))
redis.call("EXPIRE", auditKey, ttl)

return {
  tostring(storedBindings),
  tostring(redactedTotal),
  tostring(leakedTotal),
  tostring(injectionsTotal),
  tostring(tripped)
}
`;

const REHYDRATE_VAULT_LUA = `
local vaultKey = KEYS[1]
local count = tonumber(ARGV[1])
local out = {}
for i = 1, count do
  local ph = ARGV[1 + i]
  local val = redis.call("HGET", vaultKey, ph)
  if val then
    out[i] = val
  else
    out[i] = ""
  end
end
return out
`;

let redisClient: Redis | null = null;
let storageMode: "upstash-redis" | "memory-fallback" = "memory-fallback";

interface MemSessionVault {
  bindings: Map<string, string>;
  expiresAt: number;
  audit: VaultAuditSnapshot;
}

const memVaults = new Map<string, MemSessionVault>();

export function initVaultStore(): "upstash-redis" | "memory-fallback" {
  const url = process.env.UPSTASH_REDIS_REST_URL?.trim();
  const token = process.env.UPSTASH_REDIS_REST_TOKEN?.trim();

  if (url && token) {
    redisClient = new Redis({ url, token });
    storageMode = "upstash-redis";
  } else {
    redisClient = null;
    storageMode = "memory-fallback";
  }
  return storageMode;
}

export function getStorageMode(): "upstash-redis" | "memory-fallback" {
  return storageMode;
}

export async function pingRedis(): Promise<{ ok: boolean; latencyMs: number }> {
  if (!redisClient) {
    return { ok: true, latencyMs: 0 };
  }
  const t0 = performance.now();
  await redisClient.ping();
  return { ok: true, latencyMs: Math.round(performance.now() - t0) };
}

export async function sealAndAuditVault(params: {
  sessionId: string;
  entries: VaultEntry[];
  redactedCount: number;
  leakedCount: number;
  injectionsStripped: number;
  ttlSec: number;
}): Promise<VaultAuditSnapshot> {
  const ttlSec = Math.max(15, Math.min(3600, Math.round(params.ttlSec)));

  if (redisClient) {
    const flatArgs: string[] = [
      String(ttlSec),
      String(Math.max(0, Math.round(params.redactedCount))),
      String(Math.max(0, Math.round(params.leakedCount))),
      String(Math.max(0, Math.round(params.injectionsStripped))),
      String(MAX_LEAKS_BEFORE_BREAKER),
      String(params.entries.length),
    ];

    for (const item of params.entries) {
      flatArgs.push(item.placeholder, item.originalValue);
    }

    const res = (await redisClient.eval(
      SEAL_AND_AUDIT_VAULT_LUA,
      [
        `${VAULT_BINDINGS_PREFIX}${params.sessionId}`,
        `${VAULT_AUDIT_PREFIX}${params.sessionId}`,
      ],
      flatArgs
    )) as [string, string, string, string, string];

    const snap: VaultAuditSnapshot = {
      sessionId: params.sessionId,
      storedBindings: Number(res[0]),
      redactedCount: Number(res[1]),
      leakedCount: Number(res[2]),
      injectionsStripped: Number(res[3]),
      breakerTripped: res[4] === "1",
    };

    const existing = memVaults.get(params.sessionId) ?? {
      bindings: new Map<string, string>(),
      expiresAt: Date.now() + ttlSec * 1000,
      audit: snap,
    };
    for (const item of params.entries) {
      existing.bindings.set(item.placeholder, item.originalValue);
    }
    existing.expiresAt = Date.now() + ttlSec * 1000;
    existing.audit = snap;
    memVaults.set(params.sessionId, existing);

    return snap;
  }

  const now = Date.now();
  let session = memVaults.get(params.sessionId);
  if (!session || session.expiresAt <= now) {
    session = {
      bindings: new Map<string, string>(),
      expiresAt: now + ttlSec * 1000,
      audit: {
        sessionId: params.sessionId,
        storedBindings: 0,
        redactedCount: 0,
        leakedCount: 0,
        injectionsStripped: 0,
        breakerTripped: false,
      },
    };
  }

  for (const item of params.entries) {
    session.bindings.set(item.placeholder, item.originalValue);
  }
  session.expiresAt = now + ttlSec * 1000;
  session.audit.storedBindings = session.bindings.size;
  session.audit.redactedCount += Math.max(0, Math.round(params.redactedCount));
  session.audit.leakedCount += Math.max(0, Math.round(params.leakedCount));
  session.audit.injectionsStripped += Math.max(
    0,
    Math.round(params.injectionsStripped)
  );
  session.audit.breakerTripped =
    session.audit.leakedCount >= MAX_LEAKS_BEFORE_BREAKER;

  memVaults.set(params.sessionId, session);
  return { ...session.audit };
}

export async function lookupVaultPlaceholders(
  sessionId: string,
  placeholders: string[]
) {
  const unique = Array.from(new Set(placeholders));
  const resolved = new Map<string, string>();
  if (unique.length === 0) return resolved;

  if (redisClient) {
    const values = (await redisClient.eval(
      REHYDRATE_VAULT_LUA,
      [`${VAULT_BINDINGS_PREFIX}${sessionId}`],
      [String(unique.length), ...unique]
    )) as string[];

    unique.forEach((ph, idx) => {
      if (values[idx]) {
        resolved.set(ph, values[idx]);
      }
    });
    return resolved;
  }

  const session = memVaults.get(sessionId);
  if (!session || session.expiresAt <= Date.now()) {
    return resolved;
  }

  for (const ph of unique) {
    const hit = session.bindings.get(ph);
    if (hit) resolved.set(ph, hit);
  }
  return resolved;
}

export function getVaultSummary(): {
  activeVaultSessions: number;
  totalVaultBindings: number;
  trippedLeakBreakers: number;
} {
  const now = Date.now();
  let activeVaultSessions = 0;
  let totalVaultBindings = 0;
  let trippedLeakBreakers = 0;

  for (const session of memVaults.values()) {
    if (session.expiresAt > now) {
      activeVaultSessions += 1;
      totalVaultBindings += session.bindings.size;
      if (session.audit.breakerTripped) trippedLeakBreakers += 1;
    }
  }

  return {
    activeVaultSessions,
    totalVaultBindings,
    trippedLeakBreakers,
  };
}

export async function resetVaultStore(): Promise<void> {
  memVaults.clear();

  if (redisClient) {
    const keys = await redisClient.keys("cloak:*");
    if (keys.length > 0) {
      await redisClient.del(...keys);
    }
  }
}