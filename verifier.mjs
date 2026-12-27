export const REQUIRED_RECEIPT_FIELDS = [
  'ok',
  'deliveredAt',
  'entityCount',
  'payloadSha256',
];

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

async function getSubtleCrypto() {
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    return globalThis.crypto.subtle;
  }
  try {
    const { webcrypto } = await import('node:crypto');
    if (webcrypto?.subtle) {
      return webcrypto.subtle;
    }
  } catch {
    // Running in a non-Node environment without subtle crypto
  }
  throw new Error(
    'Web Crypto API (crypto.subtle) is unavailable in this environment. Use HTTPS, localhost, or Node.js.'
  );
}

/**
 * Compute lowercase hexadecimal SHA-256 digest of a UTF-8 string or Uint8Array.
 * @param {string | Uint8Array} input
 * @returns {Promise<string>}
 */
export async function sha256Hex(input) {
  let bytes;
  if (typeof input === 'string') {
    bytes = new TextEncoder().encode(input);
  } else if (input instanceof Uint8Array) {
    bytes = input;
  } else {
    throw new TypeError('sha256Hex input must be a string or Uint8Array');
  }

  const subtle = await getSubtleCrypto();
  const digest = await subtle.digest('SHA-256', bytes);
  const hashBytes = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < hashBytes.length; i += 1) {
    hex += hashBytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Inspect whether payloadText is valid JSON and estimate entity count if applicable.
 * Informational only — does not gate SHA-256 verification.
 * @param {string} payloadText
 */
export function inspectJsonPayload(payloadText) {
  if (typeof payloadText !== 'string') {
    return {
      isJson: false,
      parsed: null,
      detectedEntityCount: null,
      parseError: 'Payload must be a string',
    };
  }
  try {
    const parsed = JSON.parse(payloadText);
    let detectedEntityCount = null;
    if (Array.isArray(parsed)) {
      detectedEntityCount = parsed.length;
    } else if (parsed && typeof parsed === 'object') {
      for (const key of ['entities', 'items', 'records', 'leaks', 'results', 'data']) {
        if (Array.isArray(parsed[key])) {
          detectedEntityCount = parsed[key].length;
          break;
        }
      }
    }
    return {
      isJson: true,
      parsed,
      detectedEntityCount,
      parseError: null,
    };
  } catch (err) {
    return {
      isJson: false,
      parsed: null,
      detectedEntityCount: null,
      parseError: err instanceof Error ? err.message : 'Invalid JSON',
    };
  }
}

function isMissingValue(value) {
  if (value === undefined || value === null) return true;
  if (typeof value === 'string' && value.trim() === '') return true;
  return false;
}

/**
 * Verify an x402 X-Payment-Response deliveryReceipt against a response payload string.
 * @param {string} payloadText
 * @param {string | Record<string, unknown>} receiptInput
 */
export async function verifyDeliveryReceipt(payloadText, receiptInput) {
  if (typeof payloadText !== 'string') {
    return {
      valid: false,
      status: 'invalid-payload',
      reason: 'Payload must be a string.',
      computedSha256: null,
      expectedSha256: null,
      hashMatch: false,
      missingFields: [],
      invalidFields: ['payloadText'],
      byteLength: 0,
      receipt: null,
    };
  }

  const byteLength = new TextEncoder().encode(payloadText).byteLength;
  const computedSha256 = await sha256Hex(payloadText);

  let receipt = receiptInput;
  if (typeof receiptInput === 'string') {
    const trimmed = receiptInput.trim();
    if (!trimmed) {
      return {
        valid: false,
        status: 'invalid-receipt',
        reason: 'Receipt JSON is empty.',
        computedSha256,
        expectedSha256: null,
        hashMatch: false,
        missingFields: [...REQUIRED_RECEIPT_FIELDS],
        invalidFields: [],
        byteLength,
        receipt: null,
      };
    }
    try {
      receipt = JSON.parse(trimmed);
    } catch (err) {
      return {
        valid: false,
        status: 'invalid-receipt',
        reason: `Receipt is not valid JSON: ${err instanceof Error ? err.message : 'parse error'}`,
        computedSha256,
        expectedSha256: null,
        hashMatch: false,
        missingFields: [],
        invalidFields: ['receipt'],
        byteLength,
        receipt: null,
      };
    }
  }

  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) {
    return {
      valid: false,
      status: 'invalid-receipt',
      reason: 'Receipt must be a JSON object with ok, deliveredAt, entityCount, and payloadSha256.',
      computedSha256,
      expectedSha256: null,
      hashMatch: false,
      missingFields: [...REQUIRED_RECEIPT_FIELDS],
      invalidFields: ['receipt'],
      byteLength,
      receipt: null,
    };
  }

  const missingFields = [];
  for (const field of REQUIRED_RECEIPT_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(receipt, field) || isMissingValue(receipt[field])) {
      missingFields.push(field);
    }
  }

  const rawExpected =
    typeof receipt.payloadSha256 === 'string' ? receipt.payloadSha256.trim().toLowerCase() : null;
  const expectedSha256 = rawExpected && SHA256_HEX_RE.test(rawExpected) ? rawExpected : null;

  if (missingFields.length > 0) {
    return {
      valid: false,
      status: 'missing-fields',
      reason: `Receipt is missing required field(s): ${missingFields.join(', ')}.`,
      computedSha256,
      expectedSha256,
      hashMatch: false,
      missingFields,
      invalidFields: [],
      byteLength,
      receipt,
    };
  }

  const invalidFields = [];
  if (typeof receipt.ok !== 'boolean') {
    invalidFields.push('ok');
  }
  if (typeof receipt.deliveredAt !== 'string' || Number.isNaN(Date.parse(receipt.deliveredAt))) {
    invalidFields.push('deliveredAt');
  }
  if (
    typeof receipt.entityCount !== 'number' ||
    !Number.isInteger(receipt.entityCount) ||
    receipt.entityCount < 0
  ) {
    invalidFields.push('entityCount');
  }
  if (typeof receipt.payloadSha256 !== 'string' || !SHA256_HEX_RE.test(receipt.payloadSha256.trim())) {
    invalidFields.push('payloadSha256');
  }

  if (invalidFields.length > 0) {
    return {
      valid: false,
      status: 'invalid-receipt',
      reason: `Receipt has invalid field value(s): ${invalidFields.join(', ')}.`,
      computedSha256,
      expectedSha256,
      hashMatch: false,
      missingFields: [],
      invalidFields,
      byteLength,
      receipt,
    };
  }

  if (receipt.ok !== true) {
    return {
      valid: false,
      status: 'delivery-failed',
      reason: 'Receipt reports ok: false (delivery did not succeed).',
      computedSha256,
      expectedSha256,
      hashMatch: computedSha256 === expectedSha256,
      missingFields: [],
      invalidFields: [],
      byteLength,
      receipt,
    };
  }

  const hashMatch = computedSha256 === expectedSha256;
  if (!hashMatch) {
    return {
      valid: false,
      status: 'tampered',
      reason: 'SHA-256 mismatch: payload bytes do not match receipt payloadSha256.',
      computedSha256,
      expectedSha256,
      hashMatch: false,
      missingFields: [],
      invalidFields: [],
      byteLength,
      receipt,
    };
  }

  return {
    valid: true,
    status: 'verified',
    reason: 'Verified: payload SHA-256 matches signed X-Payment-Response deliveryReceipt.',
    computedSha256,
    expectedSha256,
    hashMatch: true,
    missingFields: [],
    invalidFields: [],
    byteLength,
    receipt: {
      ok: true,
      deliveredAt: receipt.deliveredAt,
      entityCount: receipt.entityCount,
      payloadSha256: expectedSha256,
    },
  };
}
