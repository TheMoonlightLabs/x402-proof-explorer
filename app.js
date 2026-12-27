import { verifyDeliveryReceipt, sha256Hex } from "./verifier.mjs";

const payloadEl = document.getElementById("payload-input");
const receiptEl = document.getElementById("receipt-input");
const statusEl = document.getElementById("verify-status");
const detailsEl = document.getElementById("verify-details");

const SAMPLE_PAYLOAD = JSON.stringify({
  auditId: "subleak_019f",
  totalMonthlyLeakUsd: 148.50,
  zombieSubscriptions: [
    { vendor: "UnusedAI Pro", monthlyUsd: 29.00, lastUsedDaysAgo: 94 },
    { vendor: "LegacyCloud Seats", monthlyUsd: 119.50, lastUsedDaysAgo: 61 }
  ]
}, null, 2);

async function loadPreset(tampered) {
  const hash = await sha256Hex(SAMPLE_PAYLOAD);
  payloadEl.value = tampered ? SAMPLE_PAYLOAD.replace("148.50", "999.99") : SAMPLE_PAYLOAD;
  receiptEl.value = JSON.stringify({
    ok: true,
    deliveredAt: "2026-12-27T01:40:00.000Z",
    entityCount: 2,
    payloadSha256: hash
  }, null, 2);
  await runVerify();
}

async function runVerify() {
  try {
    const res = await verifyDeliveryReceipt(payloadEl.value, receiptEl.value);
    if (res.valid) {
      statusEl.textContent = "VERIFIED: SHA-256 Match";
      statusEl.className = "status-pill ok";
    } else {
      statusEl.textContent = "FAILED: " + (res.reason || "Mismatch");
      statusEl.className = "status-pill err";
    }
    detailsEl.textContent = JSON.stringify(res, null, 2);
  } catch (err) {
    statusEl.textContent = "ERROR: " + err.message;
    statusEl.className = "status-pill err";
    detailsEl.textContent = String(err);
  }
}

document.getElementById("preset-valid").addEventListener("click", () => loadPreset(false));
document.getElementById("preset-tampered").addEventListener("click", () => loadPreset(true));
document.getElementById("preset-osv").addEventListener("click", async () => {
  const p = JSON.stringify({ tool: "osv-verify", priceUsd: 0.002, package: "lodash@4.17.20", cveCount: 3, rail: "x402" }, null, 2);
  payloadEl.value = p;
  receiptEl.value = JSON.stringify({ ok: true, deliveredAt: new Date().toISOString(), entityCount: 3, payloadSha256: await sha256Hex(p) }, null, 2);
  await runVerify();
});
document.getElementById("preset-mcp").addEventListener("click", async () => {
  const p = JSON.stringify({ tool: "mcp-probe", priceUsd: 0.005, server: "stdio://mcp-fs", tokenBudget: 1420, injections: 0, rail: "x402" }, null, 2);
  payloadEl.value = p;
  receiptEl.value = JSON.stringify({ ok: true, deliveredAt: new Date().toISOString(), entityCount: 1, payloadSha256: await sha256Hex(p) }, null, 2);
  await runVerify();
});
document.getElementById("btn-verify").addEventListener("click", runVerify);

const simPrice = document.getElementById("sim-price");
const simImpr = document.getElementById("sim-impr");
const chkSummary = document.getElementById("chk-summary");
const chkSample = document.getElementById("chk-sample");
const chkReceipt = document.getElementById("chk-receipt");

function updateSim() {
  const price = Number(simPrice.value);
  const impr = Number(simImpr.value);
  document.getElementById("lbl-price").textContent = "$" + price.toFixed(3);
  document.getElementById("lbl-impr").textContent = String(impr);

  let conv = 0.005;
  if (chkSummary.checked) conv *= 2.7;
  if (chkSample.checked) conv *= 2.1;
  if (chkReceipt.checked) conv *= 1.8;
  conv = Math.min(0.18, conv);

  const monthlyRev = impr * 30 * conv * price;
  document.getElementById("out-conv").textContent = (conv * 100).toFixed(2) + "%";
  document.getElementById("out-rev").textContent = "$" + monthlyRev.toFixed(2);
  document.getElementById("out-rail").textContent = price >= 75 ? "Compute-Wager Escrow" : "x402 Micropayment";
}

[simPrice, simImpr, chkSummary, chkSample, chkReceipt].forEach((el) => el.addEventListener("input", updateSim));
updateSim();
loadPreset(false);
