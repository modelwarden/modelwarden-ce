import assert from "node:assert/strict";
import test from "node:test";

import { _contract as C } from "../modelwarden-pi.ts";

function catalogModel(id = "gemini-flash") {
  return {
    id,
    name: id,
    context: 1_048_576,
    limit: { context: 1_048_576, output: 65_536 },
    reasoning: true,
    capabilities: { reasoning: true, input: { text: true, image: true } },
    variants: { low: { reasoning_effort: "low" }, high: { reasoning_effort: "high" } },
  };
}

function storedSnapshot(model) {
  return {
    models: [{
      ...model,
      api: "openai-completions",
      provider: "modelwarden",
      baseUrl: "http://127.0.0.1:3758/v1",
    }],
  };
}

test("mapModel opts every route into transport-level signature preservation without name guessing", () => {
  const gemini = C.mapModel(catalogModel());
  assert.equal(gemini.compat.supportsGoogleThoughtSignatures, true);
  assert.equal(gemini.compat.supportsReasoningEffort, true);
  assert.equal(gemini.thinkingLevelMap.low, "low");
  assert.equal(gemini.thinkingLevelMap.high, "high");

  const local = C.mapModel({ ...catalogModel("local_main"), reasoning: false, capabilities: { input: { text: true } }, variants: undefined });
  assert.equal(local.compat.supportsGoogleThoughtSignatures, true);
  assert.equal(local.compat.supportsReasoningEffort, undefined);
  assert.equal(local.thinkingLevelMap, undefined);
});

test("storedModels restores thinking levels and current compat even for an older snapshot", () => {
  const mapped = C.mapModel(catalogModel());
  const snapshot = storedSnapshot(mapped);
  delete snapshot.models[0].compat;

  const restored = C.storedModels(snapshot);
  assert.equal(Array.isArray(restored), true);
  assert.equal(restored.length, 1);
  assert.equal(restored[0].compat.supportsGoogleThoughtSignatures, true);
  assert.equal(restored[0].compat.supportsReasoningEffort, true);
  assert.equal(restored[0].thinkingLevelMap.low, "low");
  assert.equal(restored[0].thinkingLevelMap.high, "high");
  assert.equal(restored[0].baseUrl, "http://127.0.0.1:3758/v1");
});
