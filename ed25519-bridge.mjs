import { createPublicKey, verify } from 'node:crypto';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function buildComputeWagerV2ProposePreimage({
  partyA,
  partyB,
  partyAStakeUsd,
  partyBStakeUsd,
  lockdownDurationSec,
  expiresAt,
  oraclePubkeyHex,
  contractKind,
  memo,
}) {
  return [
    'compute-wager:v2:propose',
    partyA,
    partyB,
    String(Math.round(Number(partyAStakeUsd) * 1_000_000)),
    String(Math.round(Number(partyBStakeUsd) * 1_000_000)),
    String(lockdownDurationSec),
    expiresAt,
    String(oraclePubkeyHex).toLowerCase(),
    contractKind,
    memo,
  ].join('\n');
}

export function verifyEd25519Hex({ pubkeyHex, signatureHex, preimage }) {
  if (!/^[0-9a-f]{64}$/i.test(pubkeyHex)) return { ok: false, error: 'invalid_pubkey_hex' };
  if (!/^[0-9a-f]{128}$/i.test(signatureHex)) return { ok: false, error: 'invalid_signature_hex' };
  const spkiDer = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubkeyHex, 'hex')]);
  const keyObj = createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
  const msg = Buffer.isBuffer(preimage) ? preimage : Buffer.from(String(preimage), 'utf8');
  const ok = verify(null, msg, keyObj, Buffer.from(signatureHex, 'hex'));
  return ok ? { ok: true } : { ok: false, error: 'signature_mismatch' };
}
