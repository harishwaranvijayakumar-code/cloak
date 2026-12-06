import "reflect-metadata";
import { Injectable, Module } from "@nestjs/common";
import type { CloakShieldEngine, ShieldMode } from "../shield-engine.js";

export interface CloakPolicyUpdateDto {
  mode?: ShieldMode;
  vaultTtlSec?: number;
  redactSecrets?: boolean;
  stripInjections?: boolean;
  attackInjectionPct?: number;
}

@Injectable()
export class ShieldPolicyService {
  private engine!: CloakShieldEngine;

  bindEngine(engine: CloakShieldEngine): void {
    this.engine = engine;
  }

  applyPolicy(dto: CloakPolicyUpdateDto) {
    if (!this.engine) {
      throw new Error("CloakShieldEngine not bound to ShieldPolicyService");
    }

    if (
      dto.mode === "STRICT_CLOAK" ||
      dto.mode === "REDACT_ONLY" ||
      dto.mode === "BYPASS"
    ) {
      this.engine.policy.mode = dto.mode;
    }

    if (typeof dto.vaultTtlSec === "number") {
      this.engine.policy.vaultTtlSec = Math.min(
        3600,
        Math.max(15, Math.round(dto.vaultTtlSec))
      );
    }

    if (typeof dto.redactSecrets === "boolean") {
      this.engine.policy.redactSecrets = dto.redactSecrets;
    }

    if (typeof dto.stripInjections === "boolean") {
      this.engine.policy.stripInjections = dto.stripInjections;
    }

    if (typeof dto.attackInjectionPct === "number") {
      this.engine.policy.attackInjectionPct = Math.min(
        100,
        Math.max(0, Math.round(dto.attackInjectionPct))
      );
    }

    return {
      ok: true,
      policy: this.engine.policy,
      vault: this.engine.getVaultMetrics(),
    };
  }
}

@Module({
  providers: [ShieldPolicyService],
  exports: [ShieldPolicyService],
})
export class CloakControlModule {}