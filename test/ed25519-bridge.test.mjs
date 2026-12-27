import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { buildComputeWagerV2ProposePreimage, verifyEd25519Hex } from '../ed25519-bridge.mjs';

test('verifyEd25519Hex verifies compute-wager v2 canonical preimage', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pubkeyHex = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex');
  const preimage = buildComputeWagerV2ProposePreimage({
    partyA: 'agt_aaa',
    partyB: 'agt_bbb',
    partyAStakeUsd: 5.0,
    partyBStakeUsd: 0.0,
    lockdownDurationSec: 3600,
    expiresAt: '2027-01-01T00:00:00Z',
    oraclePubkeyHex: pubkeyHex,
    contractKind: 'sla_bond',
    memo: '99% uptime SLA bond',
  });
  const signatureHex = sign(null, Buffer.from(preimage, 'utf8'), privateKey).toString('hex');
  assert.deepEqual(verifyEd25519Hex({ pubkeyHex, signatureHex, preimage }), { ok: true });
});
