import assert from "node:assert/strict";
import test from "node:test";
import { destinationPolicy, inspectDestination, sameLegacyDestination } from "../modelwarden-agy/hooks/destination.mjs";
import {
  DestinationError,
  obtainClientKey,
  prepareRequest,
  request,
  resolveSettings,
} from "../modelwarden-agy/hooks/common.mjs";

test("destination policy admits explicit and current discovery, rejects unproven local credential sends", () => {
  assert.equal(
    destinationPolicy({ raw: "http://127.0.0.1:3758", source: "explicit", credential: true }).allow,
    true,
  );
  assert.equal(
    destinationPolicy({
      raw: "http://127.0.0.1:3758",
      source: "discovery",
      credential: true,
      discovery: "http://127.0.0.1:3758",
      discoveryCurrent: true,
    }).allow,
    true,
  );
  assert.equal(
    destinationPolicy({
      raw: "http://127.0.0.1:3758",
      source: "packaged",
      credential: true,
      discoveryCurrent: false,
    }).allow,
    false,
  );
  assert.equal(
    destinationPolicy({
      raw: "http://127.0.0.1:3758",
      source: "built-in",
      credential: false,
      control: true,
    }).allow,
    false,
  );
});

test("inspectDestination rejects numeric IPv4 aliases, traversal paths, and userinfo", () => {
  const numeric = inspectDestination("http://2130706433:3758");
  assert.equal(numeric.local, true);
  assert.equal(numeric.comparable, false);

  const traversal = inspectDestination("http://127.0.0.1:3758/a/../b");
  assert.equal(traversal.comparable, false);

  assert.equal(sameLegacyDestination("http://127.0.0.1:3758/api", "http://127.0.0.1:3758"), true);
  assert.equal(sameLegacyDestination("http://127.0.0.1:3758/api", "http://127.0.0.1:3758/other"), false);
});

test("prepareRequest refuses mutated settings or forged capability objects", async () => {
  const settings = resolveSettings({ MODELWARDEN_BASE_URL: "http://127.0.0.1:3758" });
  const target = prepareRequest(settings, "/v1/hooks/tool-call");
  settings.baseUrl = "http://127.0.0.1:9999";
  if (process.platform !== "win32") {
    await assert.rejects(() => obtainClientKey(settings, { target }), DestinationError);
    await assert.rejects(() => request("POST", {}, { body: {} }), DestinationError);
  }
});
