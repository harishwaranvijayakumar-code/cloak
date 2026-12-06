import "dotenv/config";
import "reflect-metadata";
import { NestFactory } from "@nestjs/core";
import {
  CloakControlModule,
  ShieldPolicyService,
} from "./control/policy.module.js";
import { createWireApp } from "./data/wire-router.js";
import { CloakShieldEngine } from "./shield-engine.js";
import { initVaultStore } from "./vault-store.js";

const PORT = Number(process.env.PORT ?? 4000);
const INSTANCE_ID = process.env.INSTANCE_ID ?? `cloak-${PORT}`;

async function bootstrap() {
  const storageMode = initVaultStore();
  const engine = new CloakShieldEngine();

  // Initialize Nest.js control plane context
  const nestCtx = await NestFactory.createApplicationContext(
    CloakControlModule,
    { logger: false }
  );
  const policyService = nestCtx.get(ShieldPolicyService);
  policyService.bindEngine(engine);

  const wireApp = createWireApp({
    instanceId: INSTANCE_ID,
    engine,
    policyService,
  });

  wireApp.listen(PORT, () => {
    console.log(
      `Cloak [${INSTANCE_ID}] (Nest.js Control + Express Wire) listening on http://localhost:${PORT} (${storageMode})`
    );
  });
}

void bootstrap();