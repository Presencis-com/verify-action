import { custodyReportVerifier } from "./custody-report.js";
import { createPackVerifier } from "./wasm-core.js";

export async function createPresencisVerifier({ wasm } = {}) {
  const { _core, _helpers, verifyEd25519, verifyHybridSeal, verifyTfpak } = await createPackVerifier({ wasm });
  const verifyCustodyReport = custodyReportVerifier(_core, _helpers);
  return Object.freeze({ verifyEd25519, verifyHybridSeal, verifyTfpak, verifyCustodyReport });
}
