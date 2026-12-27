import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  verifyDeliveryReceipt,
  sha256Hex,
  inspectJsonPayload,
  REQUIRED_RECEIPT_FIELDS,
} from '../verifier.mjs';

const SUBLEAK_PAYLOAD = JSON.stringify(
  {
    provider: 'subleak.x402.dev',
    query: 'acme-cloud.io',
    generatedAt: '2026-03-27T14:22:08.412Z',
    entities: [
      {
        id: 'sl-9041',
        subdomain: 'staging-auth.acme-cloud.io',
        exposure: 'public-env-backup',
        severity: 'high',
      },
      {
        id: 'sl-9042',
        subdomain: 'ci-artifacts.acme-cloud.io',
        exposure: 'open-bucket-index',
        severity: 'medium',
      },
      {
        id: 'sl-9043',
        subdomain: 'metrics-dev.acme-cloud.io',
        exposure: 'unauth-prometheus',
        severity: 'high',
      },
    ],
  },
  null,
  2
);

const SUBLEAK_SHA256 = createHash('sha256').update(SUBLEAK_PAYLOAD, 'utf8').digest('hex');

describe('sha256Hex', () => {
  it('matches node:crypto SHA-256 hex digest for UTF-8 strings', async () => {
    const computed = await sha256Hex(SUBLEAK_PAYLOAD);
    assert.equal(computed, SUBLEAK_SHA256);
    assert.equal(computed.length, 64);
  });
});

describe('verifyDeliveryReceipt', () => {
  it('verifies a valid SubLeak X-Payment-Response deliveryReceipt', async () => {
    const receipt = {
      ok: true,
      deliveredAt: '2026-03-27T14:22:08.490Z',
      entityCount: 3,
      payloadSha256: SUBLEAK_SHA256,
    };

    const result = await verifyDeliveryReceipt(SUBLEAK_PAYLOAD, receipt);
    assert.equal(result.valid, true);
    assert.equal(result.status, 'verified');
    assert.equal(result.hashMatch, true);
    assert.equal(result.computedSha256, SUBLEAK_SHA256);
    assert.equal(result.expectedSha256, SUBLEAK_SHA256);
    assert.deepEqual(result.missingFields, []);
    assert.deepEqual(result.invalidFields, []);
    assert.equal(result.receipt.entityCount, 3);
  });

  it('accepts receipt as a JSON string and normalizes uppercase hex hashes', async () => {
    const receiptJson = JSON.stringify({
      ok: true,
      deliveredAt: '2026-03-27T14:22:08.490Z',
      entityCount: 3,
      payloadSha256: SUBLEAK_SHA256.toUpperCase(),
    });

    const result = await verifyDeliveryReceipt(SUBLEAK_PAYLOAD, receiptJson);
    assert.equal(result.valid, true);
    assert.equal(result.status, 'verified');
    assert.equal(result.expectedSha256, SUBLEAK_SHA256);
  });

  it('detects a tampered payload via SHA-256 mismatch', async () => {
    const tamperedPayload = SUBLEAK_PAYLOAD.replace('"severity": "high"', '"severity": "low"');
    const receipt = {
      ok: true,
      deliveredAt: '2026-03-27T14:22:08.490Z',
      entityCount: 3,
      payloadSha256: SUBLEAK_SHA256,
    };

    const result = await verifyDeliveryReceipt(tamperedPayload, receipt);
    assert.equal(result.valid, false);
    assert.equal(result.status, 'tampered');
    assert.equal(result.hashMatch, false);
    assert.equal(result.expectedSha256, SUBLEAK_SHA256);
    assert.notEqual(result.computedSha256, SUBLEAK_SHA256);
    assert.deepEqual(result.missingFields, []);
  });

  it('rejects receipts with missing required fields', async () => {
    const partialReceipt = {
      ok: true,
      entityCount: 3,
    };

    const result = await verifyDeliveryReceipt(SUBLEAK_PAYLOAD, partialReceipt);
    assert.equal(result.valid, false);
    assert.equal(result.status, 'missing-fields');
    assert.deepEqual(result.missingFields, ['deliveredAt', 'payloadSha256']);
  });

  it('reports all missing fields when receipt is an empty object', async () => {
    const result = await verifyDeliveryReceipt(SUBLEAK_PAYLOAD, {});
    assert.equal(result.valid, false);
    assert.equal(result.status, 'missing-fields');
    assert.deepEqual(result.missingFields, REQUIRED_RECEIPT_FIELDS);
  });

  it('rejects receipts with ok: false or invalid field types', async () => {
    const failedReceipt = {
      ok: false,
      deliveredAt: '2026-03-27T14:22:08.490Z',
      entityCount: 3,
      payloadSha256: SUBLEAK_SHA256,
    };
    const failedResult = await verifyDeliveryReceipt(SUBLEAK_PAYLOAD, failedReceipt);
    assert.equal(failedResult.valid, false);
    assert.equal(failedResult.status, 'delivery-failed');

    const badHashReceipt = {
      ok: true,
      deliveredAt: 'not-a-date',
      entityCount: -1,
      payloadSha256: 'abc123',
    };
    const badHashResult = await verifyDeliveryReceipt(SUBLEAK_PAYLOAD, badHashReceipt);
    assert.equal(badHashResult.valid, false);
    assert.equal(badHashResult.status, 'invalid-receipt');
    assert.deepEqual(badHashResult.invalidFields, ['deliveredAt', 'entityCount', 'payloadSha256']);
  });
});

describe('inspectJsonPayload', () => {
  it('detects JSON entity count without rejecting arbitrary JSON shapes', () => {
    const info = inspectJsonPayload(SUBLEAK_PAYLOAD);
    assert.equal(info.isJson, true);
    assert.equal(info.detectedEntityCount, 3);
    assert.equal(info.parseError, null);
  });
});
