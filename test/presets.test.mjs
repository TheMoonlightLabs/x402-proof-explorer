import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

test("presets.json lists all 6 verified x402/SLA ecosystem rails with required metadata", () => {
  const data = JSON.parse(fs.readFileSync(new URL("../presets.json", import.meta.url), "utf8"));
  assert.equal(data.schema, "x402-proof-explorer:presets:v1");
  assert.ok(Array.isArray(data.rails) && data.rails.length >= 6);
  for (const r of data.rails) {
    assert.ok(r.id && r.artifact_id && r.maintainer && r.repo && r.endpoint && r.price_usd);
  }
});
