import * as fc from '@paulmillr/jsbt/random.js';
import { describe, it, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, ok, throws } from 'node:assert';
import { Buffer } from 'node:buffer';
import {
  createECDH,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  getCurves,
  sign as nodeSign,
  verify as nodeVerify,
} from 'node:crypto';
import { poseidonSponge } from '../src/abstract/poseidon.ts';
import { bls12_381 } from '../src/bls12-381.ts';
import { bn254 } from '../src/bn254.ts';
import {
  ed25519,
  ed25519_FROST,
  ed25519_hasher,
  ed25519ctx,
  ed25519ph,
  ristretto255,
  ristretto255_FROST,
  ristretto255_hasher,
  ristretto255_oprf,
  x25519,
} from '../src/ed25519.ts';
import {
  decaf448,
  decaf448_hasher,
  decaf448_oprf,
  ed448,
  ed448_FROST,
  ed448_hasher,
  ed448ph,
  x448,
} from '../src/ed448.ts';
import { brainpoolP256r1, brainpoolP384r1, brainpoolP512r1 } from '../src/misc.ts';
import {
  p256,
  p256_FROST,
  p256_hasher,
  p256_oprf,
  p384,
  p384_hasher,
  p384_oprf,
  p521,
  p521_hasher,
  p521_oprf,
} from '../src/nist.ts';
import {
  schnorr,
  schnorr_FROST,
  secp256k1,
  secp256k1_FROST,
  secp256k1_hasher,
} from '../src/secp256k1.ts';
import * as wc from '../src/webcrypto.ts';

const isDeno = 'deno' in process.versions;
const NODE_CURVES = isDeno ? new Set<string>() : new Set(getCurves());
const CANARY_BEFORE = 0xa5;
const CANARY_AFTER = 0x5a;

function bytesToNumber(bytes: Uint8Array): bigint {
  const hex = Buffer.from(bytes).toString('hex');
  return hex.length === 0 ? 0n : BigInt(`0x${hex}`);
}

function numberToBytes(value: bigint, length: number): Uint8Array {
  return Uint8Array.from(Buffer.from(value.toString(16).padStart(length * 2, '0'), 'hex'));
}

function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

function damagedMessage(msg: Uint8Array): Uint8Array {
  if (msg.length === 0) return Uint8Array.of(1);
  const out = msg.slice();
  out[0] ^= 1;
  return out;
}

function deterministicRng(seedA: Uint8Array, seedB: Uint8Array, label: string) {
  let counter = 0;
  return (length = 32): Uint8Array => {
    const out = new Uint8Array(length);
    let pos = 0;
    while (pos < length) {
      const h = createHash('sha256')
        .update(label)
        .update(seedA)
        .update(seedB)
        .update(
          Uint8Array.of(
            counter & 0xff,
            (counter >>> 8) & 0xff,
            (counter >>> 16) & 0xff,
            (counter >>> 24) & 0xff
          )
        )
        .digest();
      counter++;
      const take = Math.min(h.length, length - pos);
      out.set(h.subarray(0, take), pos);
      pos += take;
    }
    return out;
  };
}

type WrappedBytes = {
  view: Uint8Array;
  backing: Uint8Array;
  start: number;
  snapshot: Uint8Array;
};

function wrapBytes(bytes: Uint8Array, offset: number, asBuffer: boolean): WrappedBytes {
  const padBefore = 8 + (offset & 3);
  const backing = new Uint8Array(padBefore + bytes.length + 8);
  backing.fill(CANARY_BEFORE, 0, padBefore);
  backing.set(bytes, padBefore);
  backing.fill(CANARY_AFTER, padBefore + bytes.length);
  const view = asBuffer
    ? Buffer.from(backing.buffer, padBefore, bytes.length)
    : backing.subarray(padBefore, padBefore + bytes.length);
  return { view, backing, start: padBefore, snapshot: bytes.slice() };
}

function assertUnmodified(w: WrappedBytes, label: string) {
  for (let i = 0; i < w.start; i++) eql(w.backing[i], CANARY_BEFORE, `${label}: leading canary`);
  for (let i = 0; i < w.snapshot.length; i++)
    eql(w.backing[w.start + i], w.snapshot[i], `${label}: input mutated`);
  for (let i = w.start + w.snapshot.length; i < w.backing.length; i++)
    eql(w.backing[i], CANARY_AFTER, `${label}: trailing canary`);
}

function assertOwnedOutput(out: Uint8Array, inputs: WrappedBytes[], label: string) {
  ok(out instanceof Uint8Array, `${label}: expected Uint8Array`);
  eql(out.byteOffset, 0, `${label}: non-zero byteOffset`);
  eql(out.buffer.byteLength, out.byteLength, `${label}: oversized backing buffer`);
  for (const inp of inputs) ok(out.buffer !== inp.backing.buffer, `${label}: aliases input`);
}

function attempt<T>(fn: () => T): { ok: true; value: T } | { ok: false } {
  try {
    return { ok: true, value: fn() };
  } catch {
    return { ok: false };
  }
}

type WeierstrassInfo = {
  name: string;
  curve: any;
  nodeName: string;
  jwkCurve?: string;
  hashName?: string;
};

const WEIERSTRASS_CURVES: WeierstrassInfo[] = [
  {
    name: 'secp256k1',
    curve: secp256k1,
    nodeName: 'secp256k1',
    jwkCurve: 'secp256k1',
    hashName: 'sha256',
  },
  { name: 'p256', curve: p256, nodeName: 'prime256v1', jwkCurve: 'P-256', hashName: 'sha256' },
  { name: 'p384', curve: p384, nodeName: 'secp384r1', jwkCurve: 'P-384', hashName: 'sha384' },
  { name: 'p521', curve: p521, nodeName: 'secp521r1', jwkCurve: 'P-521', hashName: 'sha512' },
  { name: 'brainpoolP256r1', curve: brainpoolP256r1, nodeName: 'brainpoolP256r1' },
  { name: 'brainpoolP384r1', curve: brainpoolP384r1, nodeName: 'brainpoolP384r1' },
  { name: 'brainpoolP512r1', curve: brainpoolP512r1, nodeName: 'brainpoolP512r1' },
];

const EDWARDS_CURVES = [
  { name: 'ed25519', curve: ed25519, jwkCurve: 'Ed25519', keyLen: 32 },
  { name: 'ed448', curve: ed448, jwkCurve: 'Ed448', keyLen: 57 },
] as const;

const MONTGOMERY_CURVES = [
  { name: 'x25519', curve: x25519, jwkCurve: 'X25519', keyLen: 32 },
  { name: 'x448', curve: x448, jwkCurve: 'X448', keyLen: 56 },
] as const;

function normSecret(curve: any, bytes: Uint8Array): Uint8Array {
  const order = curve.Point.Fn.ORDER;
  const s = (bytesToNumber(bytes) % (order - 1n)) + 1n;
  return numberToBytes(s, curve.lengths.secretKey);
}

function nodeEcKeyPair(info: WeierstrassInfo, secret: Uint8Array, pub: Uint8Array) {
  const affine = info.curve.Point.fromBytes(pub).toAffine();
  const len = info.curve.Point.Fp.BYTES;
  const jwk = {
    kty: 'EC' as const,
    crv: info.jwkCurve!,
    x: b64(numberToBytes(affine.x, len)),
    y: b64(numberToBytes(affine.y, len)),
    d: b64(secret),
  };
  const privateKey = createPrivateKey({ key: jwk, format: 'jwk' });
  return { privateKey, publicKey: createPublicKey(privateKey) };
}

function nodeOkpKeyPair(crv: string, secret: Uint8Array, pub: Uint8Array) {
  const jwk = { kty: 'OKP' as const, crv, x: b64(pub), d: b64(secret) };
  const privateKey = createPrivateKey({ key: jwk, format: 'jwk' });
  return { privateKey, publicKey: createPublicKey(privateKey) };
}

// Bun 1.4 node:crypto has no Ed448/X448, so only cross-check curves the runtime can import.
function nodeOkpWorks(info: { curve: any; jwkCurve: string; keyLen: number }): boolean {
  try {
    const sk = new Uint8Array(info.keyLen).fill(1);
    nodeOkpKeyPair(info.jwkCurve, sk, info.curve.getPublicKey(sk));
    return true;
  } catch {
    return false;
  }
}

describe('property', () => {
  if (!isDeno && NODE_CURVES.has('prime256v1')) {
    const NODE_EDWARDS = EDWARDS_CURVES.filter(nodeOkpWorks);
    const NODE_MONTGOMERY = MONTGOMERY_CURVES.filter(nodeOkpWorks);
    it('Node node:crypto differential: Weierstrass & Montgomery ECDH + raw pubkey validation', () => {
      const supported = WEIERSTRASS_CURVES.filter((c) => NODE_CURVES.has(c.nodeName));
      fc.assert(
        fc.property(
          fc.constantFrom(...supported),
          fc.bytes({ minLength: 66, maxLength: 66 }),
          fc.bytes({ minLength: 66, maxLength: 66 }),
          fc.constantFrom(0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0xff),
          fc.int({ min: 0, max: 3 }),
          fc.constantFrom(false, true),
          (info, rawA, rawB, badPrefix, offset, asBuffer) => {
            const skA = normSecret(info.curve, rawA);
            const skB = normSecret(info.curve, rawB);
            const skAW = wrapBytes(skA, offset, asBuffer);
            const skBW = wrapBytes(skB, (offset + 1) & 3, !asBuffer);
            const pubA = info.curve.getPublicKey(skAW.view, true);
            const pubB = info.curve.getPublicKey(skBW.view, true);
            assertOwnedOutput(pubA, [skAW], `${info.name}:getPublicKey`);

            const ecdhA = createECDH(info.nodeName);
            ecdhA.setPrivateKey(skA);
            eql(Uint8Array.from(ecdhA.getPublicKey(undefined, 'compressed')), pubA);

            const sharedAB = info.curve.getSharedSecret(skAW.view, pubB);
            const sharedBA = info.curve.getSharedSecret(skBW.view, pubA);
            eql(sharedAB, sharedBA, `${info.name}: ECDH symmetry`);
            eql(
              sharedAB.subarray(1),
              Uint8Array.from(ecdhA.computeSecret(pubB)),
              `${info.name}: ECDH vs node:crypto`
            );

            // Raw mutated SEC1 prefix validation parity + fail-closed ECDH check
            const mutatedPub = pubB.slice();
            mutatedPub[0] = badPrefix;
            if (badPrefix === 0x02 || badPrefix === 0x03) mutatedPub[mutatedPub.length - 1] ^= 1;
            const nobleValid = info.curve.utils.isValidPublicKey(mutatedPub);
            const nodeValid = attempt(() => ecdhA.computeSecret(mutatedPub)).ok;
            eql(nobleValid, nodeValid, `${info.name}: raw pubkey validity parity`);
            const nobleEcdh = attempt(() => info.curve.getSharedSecret(skA, mutatedPub));
            if (!nodeValid) ok(!nobleEcdh.ok, `${info.name}: fail-closed ECDH`);

            assertUnmodified(skAW, `${info.name}:skA`);
            assertUnmodified(skBW, `${info.name}:skB`);
          }
        ),
        { numRuns: 25 }
      );

      // Montgomery X25519 / X448 vs Node JWK diffieHellman
      fc.assert(
        fc.property(
          fc.constantFrom(...NODE_MONTGOMERY),
          fc.bytes({ minLength: 56, maxLength: 56 }),
          fc.bytes({ minLength: 56, maxLength: 56 }),
          fc.int({ min: 0, max: 3 }),
          (info, rawA, rawB, offset) => {
            const skA = rawA.subarray(0, info.keyLen);
            const skB = rawB.subarray(0, info.keyLen);
            const skAW = wrapBytes(skA, offset, false);
            const skBW = wrapBytes(skB, (offset + 1) & 3, true);
            const pubA = info.curve.getPublicKey(skAW.view);
            const pubB = info.curve.getPublicKey(skBW.view);
            const sharedAB = info.curve.getSharedSecret(skAW.view, pubB);
            const sharedBA = info.curve.getSharedSecret(skBW.view, pubA);
            eql(sharedAB, sharedBA, `${info.name}: symmetry`);
            const kpA = nodeOkpKeyPair(info.jwkCurve, skA, pubA);
            const kpB = nodeOkpKeyPair(info.jwkCurve, skB, pubB);
            const nodeShared = Uint8Array.from(
              diffieHellman({ privateKey: kpA.privateKey, publicKey: kpB.publicKey })
            );
            eql(sharedAB, nodeShared, `${info.name}: vs node:crypto`);
            assertUnmodified(skAW, `${info.name}:skA`);
            assertUnmodified(skBW, `${info.name}:skB`);
          }
        ),
        { numRuns: 20 }
      );
    });

    it('Node node:crypto differential: ECDSA (IEEE-P1363 & mutated DER) + EdDSA (strict vs ZIP-215)', () => {
      const signCurves = WEIERSTRASS_CURVES.filter(
        (c) => c.jwkCurve && NODE_CURVES.has(c.nodeName)
      );
      fc.assert(
        fc.property(
          fc.constantFrom(...signCurves),
          fc.bytes({ minLength: 66, maxLength: 66 }),
          fc.bytes({ minLength: 0, maxLength: 128 }),
          fc.constantFrom(0, 1, 2, 3, 4, -1),
          fc.constantFrom(0x00, 0x02, 0x30, 0x7f, 0x80, 0x81, 0xff),
          fc.int({ min: 0, max: 3 }),
          (info, rawSk, msg, derMutPos, derMutByte, offset) => {
            const sk = normSecret(info.curve, rawSk);
            const pub = info.curve.getPublicKey(sk, true);
            const kp = attempt(() => nodeEcKeyPair(info, sk, pub));
            if (!kp.ok) return; // Skip curves unsupported by OpenSSL JWK (e.g. secp256k1 in some builds)

            const mW = wrapBytes(msg, offset, true);
            // Compact (IEEE-P1363) bidirectional interop
            const sig = info.curve.sign(mW.view, sk);
            ok(info.curve.verify(sig, mW.view, pub), `${info.name}: self verify`);
            ok(
              nodeVerify(
                info.hashName!,
                msg,
                { key: kp.value.publicKey, dsaEncoding: 'ieee-p1363' },
                sig
              ),
              `${info.name}: node verify compact`
            );
            const nodeSig = Uint8Array.from(
              nodeSign(info.hashName!, msg, { key: kp.value.privateKey, dsaEncoding: 'ieee-p1363' })
            );
            ok(
              info.curve.verify(nodeSig, msg, pub, { lowS: false }),
              `${info.name}: noble verify node compact (lowS: false)`
            );

            // DER bidirectional interop + structure-aware ASN.1 corruption
            const derSig = info.curve.sign(mW.view, sk, { format: 'der' });
            ok(
              nodeVerify(
                info.hashName!,
                msg,
                { key: kp.value.publicKey, dsaEncoding: 'der' },
                derSig
              ),
              `${info.name}: node verify DER`
            );
            const nodeDer = Uint8Array.from(
              nodeSign(info.hashName!, msg, { key: kp.value.privateKey, dsaEncoding: 'der' })
            );
            ok(
              info.curve.verify(nodeDer, msg, pub, { format: 'der', lowS: false }),
              `${info.name}: noble verify node DER`
            );

            const badDer = derSig.slice();
            const idx = derMutPos < 0 ? badDer.length - 1 : Math.min(derMutPos, badDer.length - 1);
            badDer[idx] = badDer[idx] === derMutByte ? derMutByte ^ 0x01 : derMutByte;
            const nobleBad = attempt(() =>
              info.curve.verify(badDer, msg, pub, { format: 'der', lowS: false })
            );
            const nodeBad = attempt(() =>
              nodeVerify(
                info.hashName!,
                msg,
                { key: kp.value.publicKey, dsaEncoding: 'der' },
                badDer
              )
            );
            // Noble must never accept a malformed DER signature that OpenSSL rejects.
            if (!nodeBad.ok || !nodeBad.value) {
              ok(!(nobleBad.ok && nobleBad.value), `${info.name}: mutated DER false-accept`);
            }
            assertUnmodified(mW, `${info.name}:msg`);
          }
        ),
        { numRuns: 20 }
      );

      // Ed25519 / Ed448 bidirectional interop + ZIP-215 superset invariant under raw corruption
      fc.assert(
        fc.property(
          fc.constantFrom(...NODE_EDWARDS),
          fc.bytes({ minLength: 57, maxLength: 57 }),
          fc.bytes({ minLength: 0, maxLength: 128 }),
          fc.constantFrom(0, 1, 2, 3),
          (info, rawSk, msg, mutMode) => {
            const sk = rawSk.subarray(0, info.keyLen);
            const pub = info.curve.getPublicKey(sk);
            const kp = nodeOkpKeyPair(info.jwkCurve, sk, pub);
            const sig = info.curve.sign(msg, sk);
            const nSig = Uint8Array.from(nodeSign(null, msg, kp.privateKey));
            eql(sig, nSig, `${info.name}: deterministic sign vs node:crypto`);
            ok(nodeVerify(null, msg, kp.publicKey, sig), `${info.name}: node verify`);

            // Structure-aware raw mutation of signature/pubkey: strict == nodeVerify, and strict => zip215
            const badSig = sig.slice();
            const badPub = pub.slice();
            if (mutMode === 0)
              badSig[badSig.length - 1] ^= 0x80; // sign/high bit
            else if (mutMode === 1)
              badSig[0] ^= 1; // R low bit
            else if (mutMode === 2) {
              badPub.fill(0);
              badPub[0] = 0x01; // low-order point
            } else badSig[badSig.length >> 1] ^= 0x40; // S coordinate

            const strict = info.curve.verify(badSig, msg, badPub, { zip215: false });
            const zip215 = info.curve.verify(badSig, msg, badPub, { zip215: true });
            ok(!strict || zip215, `${info.name}: strict => zip215 superset invariant`);
            if (mutMode !== 2) {
              const nodeOk = nodeVerify(null, msg, kp.publicKey, badSig);
              eql(strict, nodeOk, `${info.name}: strict verify == nodeVerify`);
            }
          }
        ),
        { numRuns: 20 }
      );
    });
  }

  it('WebCrypto vs pure-JS differential & JWK public-key d non-leakage', async () => {
    const entries = [
      { name: 'p256', wc: wc.p256, pure: p256, kind: 'weierstrass' as const },
      { name: 'p384', wc: wc.p384, pure: p384, kind: 'weierstrass' as const },
      { name: 'p521', wc: wc.p521, pure: p521, kind: 'weierstrass' as const },
      { name: 'ed25519', wc: wc.ed25519, pure: ed25519, kind: 'edwards' as const },
      { name: 'ed448', wc: wc.ed448, pure: ed448, kind: 'edwards' as const },
      { name: 'x25519', wc: wc.x25519, pure: x25519, kind: 'montgomery' as const },
      { name: 'x448', wc: wc.x448, pure: x448, kind: 'montgomery' as const },
    ];
    const supported = [];
    for (const e of entries) {
      if (await e.wc.isSupported()) supported.push(e);
    }
    if (supported.length === 0) return;

    await fc.assert(
      fc.asyncProperty(
        fc.constantFrom(...supported),
        fc.bytes({ minLength: 0, maxLength: 96 }),
        async (entry, msg) => {
          const keys = await entry.wc.keygen();
          const pubFromSk = await entry.wc.getPublicKey(keys.secretKey);
          eql(pubFromSk, keys.publicKey, `WebCrypto ${entry.name}: getPublicKey`);

          if (entry.kind === 'weierstrass' || entry.kind === 'edwards') {
            const jwkPub = (await entry.wc.getPublicKey(keys.secretKey, {
              formatPub: 'jwk',
            })) as Record<string, unknown>;
            eql(jwkPub.d, undefined, `WebCrypto ${entry.name}: JWK pub must not leak d`);
            const jwkSec = await entry.wc.utils.convertSecretKey(keys.secretKey, 'pkcs8', 'jwk');
            const jwkPub2 = (await entry.wc.getPublicKey(jwkSec, {
              formatSec: 'jwk',
              formatPub: 'jwk',
            })) as Record<string, unknown>;
            eql(jwkPub2.d, undefined, `WebCrypto ${entry.name}: JWK->JWK pub must not leak d`);

            const rawPub = await entry.wc.utils.convertPublicKey(keys.publicKey, 'spki', 'raw');
            const rawSk = await entry.wc.utils.convertSecretKey(keys.secretKey, 'pkcs8', 'raw');
            const wcSig = await (entry.wc as any).sign(msg, keys.secretKey);
            ok(await (entry.wc as any).verify(wcSig, msg, keys.publicKey));
            ok(!(await (entry.wc as any).verify(wcSig, damagedMessage(msg), keys.publicKey)));

            const pureOpts =
              entry.kind === 'weierstrass' ? { prehash: true, lowS: false } : undefined;
            ok(
              (entry.pure as any).verify(wcSig, msg, rawPub, pureOpts),
              `pure verify wc ${entry.name}`
            );
            const pureSig = (entry.pure as any).sign(msg, rawSk);
            ok(
              await (entry.wc as any).verify(pureSig, msg, keys.publicKey),
              `wc verify pure ${entry.name}`
            );
          } else {
            const keysB = await entry.wc.keygen();
            const rawSkA = await entry.wc.utils.convertSecretKey(keys.secretKey, 'pkcs8', 'raw');
            const rawPubB = await entry.wc.utils.convertPublicKey(keysB.publicKey, 'spki', 'raw');
            const wcShared = await (entry.wc as any).getSharedSecret(
              keys.secretKey,
              keysB.publicKey
            );
            const pureShared = (entry.pure as any).getSharedSecret(rawSkA, rawPubB);
            eql(wcShared, pureShared, `WebCrypto ${entry.name}: ECDH vs pure-JS`);
          }
        }
      ),
      { numRuns: 14 }
    );
  });

  it('OPRF / VOPRF / POPRF: round-trip, uncompressed rejection, proof tamper & info separation', () => {
    const suites = [
      { name: 'p256', suite: p256_oprf, weierstrass: p256 },
      { name: 'p384', suite: p384_oprf, weierstrass: p384 },
      { name: 'p521', suite: p521_oprf, weierstrass: p521 },
      { name: 'ristretto255', suite: ristretto255_oprf, weierstrass: undefined },
      { name: 'decaf448', suite: decaf448_oprf, weierstrass: undefined },
    ] as const;

    fc.assert(
      fc.property(
        fc.constantFrom(...suites),
        fc.bytes({ minLength: 32, maxLength: 32 }),
        fc.bytes({ minLength: 8, maxLength: 8 }),
        fc.bytes({ minLength: 0, maxLength: 64 }),
        fc.bytes({ minLength: 0, maxLength: 32 }),
        (entry, seed, salt, msg, keyInfo) => {
          const rng = deterministicRng(seed, salt, `oprf:${entry.name}`);
          const msgW = wrapBytes(msg, salt[0] & 3, (salt[1] & 1) === 1);

          // OPRF
          const keys = entry.suite.oprf.deriveKeyPair(seed, keyInfo);
          const { blind, blinded } = entry.suite.oprf.blind(msgW.view, rng);
          const evaluated = entry.suite.oprf.blindEvaluate(keys.secretKey, blinded);
          const finalized = entry.suite.oprf.finalize(msgW.view, blind, evaluated);
          eql(
            finalized,
            entry.suite.oprf.evaluate(keys.secretKey, msgW.view),
            `${entry.name}: OPRF`
          );
          assertUnmodified(msgW, `${entry.name}: OPRF msg`);
          if (entry.weierstrass) {
            const uncompressed = entry.weierstrass.Point.fromBytes(blinded).toBytes(false);
            throws(
              () => entry.suite.oprf.blindEvaluate(keys.secretKey, uncompressed),
              `${entry.name}: OPRF uncompressed rejection`
            );
          }

          // VOPRF + 1-bit tampered DLEQ proof rejection
          const vkeys = entry.suite.voprf.deriveKeyPair(seed, keyInfo);
          const vb = entry.suite.voprf.blind(msg, rng);
          const ve = entry.suite.voprf.blindEvaluate(
            vkeys.secretKey,
            vkeys.publicKey,
            vb.blinded,
            rng
          );
          const vfin = entry.suite.voprf.finalize(
            msg,
            vb.blind,
            ve.evaluated,
            vb.blinded,
            vkeys.publicKey,
            ve.proof
          );
          eql(vfin, entry.suite.voprf.evaluate(vkeys.secretKey, msg), `${entry.name}: VOPRF`);
          const badProof = ve.proof.slice();
          badProof[salt[2] % badProof.length] ^= 1;
          throws(
            () =>
              entry.suite.voprf.finalize(
                msg,
                vb.blind,
                ve.evaluated,
                vb.blinded,
                vkeys.publicKey,
                badProof
              ),
            `${entry.name}: VOPRF tampered proof`
          );

          // POPRF + info domain separation
          const pop = entry.suite.poprf(keyInfo);
          const pkeys = pop.deriveKeyPair(seed, keyInfo);
          const pb = pop.blind(msg, pkeys.publicKey, rng);
          const pe = pop.blindEvaluate(pkeys.secretKey, pb.blinded, rng);
          const pfin = pop.finalize(
            msg,
            pb.blind,
            pe.evaluated,
            pb.blinded,
            pe.proof,
            pb.tweakedKey
          );
          const pdir = pop.evaluate(pkeys.secretKey, msg);
          eql(pfin, pdir, `${entry.name}: POPRF`);
          const altInfo = keyInfo.length === 0 ? Uint8Array.of(1) : damagedMessage(keyInfo);
          const pAlt = entry.suite.poprf(altInfo).evaluate(pkeys.secretKey, msg);
          ok(!Buffer.from(pdir).equals(Buffer.from(pAlt)), `${entry.name}: POPRF info separation`);
        }
      ),
      { numRuns: 10 }
    );
  });

  it('FROST Sign & DKG: nonce reuse, share/sig tamper, roster substitution & native interop', () => {
    const suites = [
      { name: 'secp256k1', suite: secp256k1_FROST, native: undefined },
      { name: 'schnorr', suite: schnorr_FROST, native: schnorr },
      { name: 'p256', suite: p256_FROST, native: undefined },
      { name: 'ed25519', suite: ed25519_FROST, native: ed25519 },
      { name: 'ristretto255', suite: ristretto255_FROST, native: undefined },
      { name: 'ed448', suite: ed448_FROST, native: ed448 },
    ] as const;

    fc.assert(
      fc.property(
        fc.constantFrom(...suites),
        fc.bytes({ minLength: 16, maxLength: 16 }),
        fc.bytes({ minLength: 8, maxLength: 8 }),
        fc.bytes({ minLength: 0, maxLength: 64 }),
        (entry, seedA, seedB, msg) => {
          const rng = deterministicRng(seedA, seedB, `frost:${entry.name}`);
          const deal = entry.suite.trustedDealer({ min: 2, max: 3 }, undefined, undefined, rng);
          const ids = Object.keys(deal.secretShares);
          const chosen = [ids[0], ids[1 + (seedA[0] & 1)]];
          const c0 = entry.suite.commit(deal.secretShares[chosen[0]], rng);
          const c1 = entry.suite.commit(deal.secretShares[chosen[1]], rng);
          const comms = [c0.commitments, c1.commitments];
          const s0 = entry.suite.signShare(
            deal.secretShares[chosen[0]],
            deal.public,
            c0.nonces,
            comms,
            msg
          );
          const s1 = entry.suite.signShare(
            deal.secretShares[chosen[1]],
            deal.public,
            c1.nonces,
            comms,
            msg
          );

          // Nonce reuse must throw
          throws(() =>
            entry.suite.signShare(deal.secretShares[chosen[0]], deal.public, c0.nonces, comms, msg)
          );
          ok(entry.suite.verifyShare(deal.public, comms, msg, chosen[0], s0));
          ok(entry.suite.verifyShare(deal.public, comms, msg, chosen[1], s1));

          const sig = entry.suite.aggregate(deal.public, comms, msg, {
            [chosen[0]]: s0,
            [chosen[1]]: s1,
          });
          const groupPub = deal.public.commitments[0];
          ok(entry.suite.verify(sig, msg, groupPub), `${entry.name}: FROST verify`);
          ok(!entry.suite.verify(sig, damagedMessage(msg), groupPub), `${entry.name}: damaged msg`);

          // Tampered share rejected during aggregate
          const badShare = s1.slice();
          badShare[0] ^= 1;
          throws(() =>
            entry.suite.aggregate(deal.public, comms, msg, {
              [chosen[0]]: s0,
              [chosen[1]]: badShare,
            })
          );

          // Tampered signature must return false without throwing
          const badSig = sig.slice();
          badSig[seedB[0] % badSig.length] ^= 1;
          eql(
            entry.suite.verify(badSig, msg, groupPub),
            false,
            `${entry.name}: bad sig returns false`
          );

          // Native curve verify interop
          if (entry.native) {
            const nativePub = entry.name === 'schnorr' ? groupPub.subarray(1) : groupPub;
            ok(entry.native.verify(sig, msg, nativePub), `${entry.name}: native curve interop`);
          }

          // DKG 2-of-3 + roster-substitution attack rejection
          const id1 = entry.suite.Identifier.fromNumber(1);
          const id2 = entry.suite.Identifier.fromNumber(2);
          const id3 = entry.suite.Identifier.fromNumber(3);
          const id4 = entry.suite.Identifier.fromNumber(4);
          const signers = { min: 2, max: 3 };
          const r1 = [id1, id2, id3].map((id) =>
            entry.suite.DKG.round1(id, signers, undefined, rng)
          );
          const pubs = r1.map((x) => x.public);
          throws(() => entry.suite.DKG.round2(r1[0].secret, [pubs[1], pubs[2]], [id1, id2, id4]));

          const r2 = r1.map((x, idx) =>
            entry.suite.DKG.round2(
              x.secret,
              pubs.filter((_, j) => j !== idx),
              [id1, id2, id3]
            )
          );
          const allIds = [id1, id2, id3];
          const r3 = r1.map((x, idx) =>
            entry.suite.DKG.round3(
              x.secret,
              pubs.filter((_, j) => j !== idx),
              r2.filter((_, j) => j !== idx).map((pkg) => pkg[allIds[idx]])
            )
          );
          eql(r3[0].public.commitments[0], r3[1].public.commitments[0]);
          eql(r3[1].public.commitments[0], r3[2].public.commitments[0]);
          const dc0 = entry.suite.commit(r3[0].secret, rng);
          const dc2 = entry.suite.commit(r3[2].secret, rng);
          const dComms = [dc0.commitments, dc2.commitments];
          const ds0 = entry.suite.signShare(r3[0].secret, r3[0].public, dc0.nonces, dComms, msg);
          const ds2 = entry.suite.signShare(r3[2].secret, r3[2].public, dc2.nonces, dComms, msg);
          const dSig = entry.suite.aggregate(r3[0].public, dComms, msg, { [id1]: ds0, [id3]: ds2 });
          ok(entry.suite.verify(dSig, msg, r3[0].public.commitments[0]));
        }
      ),
      { numRuns: 8 }
    );
  });

  it('EdDSA variants, PrimeOrderGroup canonicality, and Hash-to-Curve invariants', () => {
    // EdDSA context domain separation
    fc.assert(
      fc.property(
        fc.constantFrom(
          { name: 'ed25519ctx', curve: ed25519ctx, keyLen: 32, requireCtx: true },
          { name: 'ed25519ph', curve: ed25519ph, keyLen: 32, requireCtx: false },
          { name: 'ed448ph', curve: ed448ph, keyLen: 57, requireCtx: false }
        ),
        fc.bytes({ minLength: 57, maxLength: 57 }),
        fc.bytes({ minLength: 0, maxLength: 96 }),
        fc.bytes({ minLength: 1, maxLength: 64 }),
        (entry, rawSk, msg, ctx) => {
          const sk = rawSk.subarray(0, entry.keyLen);
          const pub = entry.curve.getPublicKey(sk);
          if (entry.requireCtx) {
            throws(() => entry.curve.sign(msg, sk, { context: new Uint8Array(0) }));
          }
          const sig = entry.curve.sign(msg, sk, { context: ctx });
          ok(entry.curve.verify(sig, msg, pub, { context: ctx }));
          ok(!entry.curve.verify(sig, damagedMessage(msg), pub, { context: ctx }));
          const altCtx = ctx.slice();
          altCtx[0] ^= 1;
          ok(
            !entry.curve.verify(sig, msg, pub, { context: altCtx }),
            `${entry.name}: ctx separation`
          );
        }
      ),
      { numRuns: 15 }
    );

    // Prime-order groups (ristretto255, decaf448): mutated encoding canonicality + oversized DST
    fc.assert(
      fc.property(
        fc.constantFrom(
          { name: 'ristretto255', grp: ristretto255, hasher: ristretto255_hasher },
          { name: 'decaf448', grp: decaf448, hasher: decaf448_hasher }
        ),
        fc.bytes({ minLength: 32, maxLength: 64 }),
        fc.bytes({ minLength: 0, maxLength: 64 }),
        fc.int({ min: 0, max: 255 }),
        (entry, scalarBytes, msg, flipIdx) => {
          const s = (bytesToNumber(scalarBytes) % (entry.grp.Point.Fn.ORDER - 1n)) + 1n;
          const P = entry.grp.Point.BASE.multiply(s);
          const enc = P.toBytes();
          ok(entry.grp.Point.fromBytes(enc).equals(P));
          ok(entry.grp.Point.ZERO.isSmallOrder());
          const bad = enc.slice();
          bad[flipIdx % bad.length] ^= 1;
          const decoded = attempt(() => entry.grp.Point.fromBytes(bad));
          if (decoded.ok) eql(decoded.value.toBytes(), bad, `${entry.name}: canonical encoding`);

          // Oversized (>255B) DST in hashToCurve & hashToScalar
          const bigDst = new Uint8Array(260).fill(0x55);
          const H = entry.hasher.hashToCurve(msg, { DST: bigDst });
          eql(entry.grp.Point.fromBytes(H.toBytes()).toBytes(), H.toBytes());
          const hs = entry.hasher.hashToScalar(msg, { DST: bigDst });
          ok(hs >= 0n && hs < entry.grp.Point.Fn.ORDER);
        }
      ),
      { numRuns: 15 }
    );

    // Hash-to-curve oversized DST & Weierstrass mapToCurve(u + p) === mapToCurve(u)
    const hashers = [
      { hasher: secp256k1_hasher, Fp: secp256k1.Point.Fp },
      { hasher: p256_hasher, Fp: p256.Point.Fp },
      { hasher: p384_hasher, Fp: p384.Point.Fp },
      { hasher: p521_hasher, Fp: p521.Point.Fp },
      { hasher: ed25519_hasher, Fp: undefined },
      { hasher: ed448_hasher, Fp: undefined },
    ] as const;
    fc.assert(
      fc.property(
        fc.constantFrom(...hashers),
        fc.bytes({ minLength: 0, maxLength: 64 }),
        fc.bytes({ minLength: 32, maxLength: 66 }),
        (entry, msg, uBytes) => {
          const bigDst = new Uint8Array(270).fill(0x33);
          const P = entry.hasher.hashToCurve(msg, { DST: bigDst });
          if (!P.is0()) P.assertValidity();
          throws(() => entry.hasher.hashToCurve(msg, { DST: new Uint8Array(0) }));
          const Pempty = entry.hasher.hashToCurve(msg, {
            DST: new Uint8Array(0),
            allowEmptyDST: true,
          });
          if (!Pempty.is0()) Pempty.assertValidity();
          if (entry.Fp) {
            const u = bytesToNumber(uBytes) % entry.Fp.ORDER;
            ok(entry.hasher.mapToCurve(u).equals(entry.hasher.mapToCurve(u + entry.Fp.ORDER)));
          }
        }
      ),
      { numRuns: 15 }
    );
  });

  it('BLS12-381 / BN254 batch & subgroup invariants + Poseidon sponge chunk invariance', () => {
    fc.assert(
      fc.property(
        fc.bytes({ minLength: 32, maxLength: 32 }),
        fc.bytes({ minLength: 32, maxLength: 32 }),
        fc.bytes({ minLength: 1, maxLength: 48 }),
        (rawA, rawB, msg) => {
          const r = bls12_381.fields.Fr.ORDER;
          const a = (bytesToNumber(rawA) % (r - 1n)) + 1n;
          const b0 = (bytesToNumber(rawB) % (r - 1n)) + 1n;
          const b = a === b0 ? (b0 === 1n ? 2n : b0 - 1n) : b0;
          const skA = numberToBytes(a, 32);
          const skB = numberToBytes(b, 32);

          // shortSignatures verifyBatch + swapped-message rejection
          const ss = bls12_381.shortSignatures;
          const m1 = ss.hash(msg);
          const m2 = ss.hash(damagedMessage(msg));
          const sig1 = ss.sign(m1, skA);
          const sig2 = ss.sign(m2, skB);
          const pk1 = ss.getPublicKey(skA);
          const pk2 = ss.getPublicKey(skB);
          const agg = ss.aggregateSignatures([sig1, sig2]);
          ok(
            ss.verifyBatch(agg, [
              { message: m1, publicKey: pk1 },
              { message: m2, publicKey: pk2 },
            ])
          );
          ok(
            !ss.verifyBatch(agg, [
              { message: m2, publicKey: pk1 },
              { message: m1, publicKey: pk2 },
            ])
          );

          // longSignatures infinity aggregate
          const ls = bls12_381.longSignatures;
          const lpk = ls.getPublicKey(skA);
          const lsig = ls.sign(ls.hash(msg), skA);
          ok(ls.aggregatePublicKeys([lpk, lpk.negate()]).is0());
          ok(ls.aggregateSignatures([lsig, lsig.negate()]).is0());

          // pairingBatch === product of pairings
          const P1 = bls12_381.G1.Point.BASE.multiply(a);
          const P2 = bls12_381.G1.Point.BASE.multiply(b);
          const Q1 = bls12_381.G2.Point.BASE.multiply(b);
          const Q2 = bls12_381.G2.Point.BASE.multiply(a);
          const batch = bls12_381.pairingBatch([
            { g1: P1, g2: Q1 },
            { g1: P2, g2: Q2 },
          ]);
          const prod = bls12_381.fields.Fp12.mul(
            bls12_381.pairing(P1, Q1),
            bls12_381.pairing(P2, Q2)
          );
          ok(bls12_381.fields.Fp12.eql(batch, prod));

          // BN254 G2 clearCofactor & non-canonical x.c0 + p rejection
          const bnQ = bn254.G2.Point.BASE.multiply((a % (bn254.fields.Fr.ORDER - 1n)) + 1n);
          ok(!bnQ.clearCofactor().is0());
          const p = bn254.fields.Fp.ORDER;
          const g2 = bn254.G2.Point.BASE.toAffine();
          const badG2 = new Uint8Array(128);
          badG2.set(numberToBytes(g2.x.c0 + p, 32), 0);
          badG2.set(numberToBytes(g2.x.c1, 32), 32);
          badG2.set(numberToBytes(g2.y.c0, 32), 64);
          badG2.set(numberToBytes(g2.y.c1, 32), 96);
          throws(() => bn254.G2.Point.fromBytes(badG2));
        }
      ),
      { numRuns: 5 }
    );

    // Poseidon sponge chunk-splitting invariance over BN254 Fr
    const Fr = bn254.fields.Fr;
    const rc = Array.from({ length: 65 }, (_, i) => [
      Fr.create(BigInt(i * 3 + 1)),
      Fr.create(BigInt(i * 3 + 2)),
      Fr.create(BigInt(i * 3 + 3)),
    ]);
    const mds = [
      [2n, 1n, 1n],
      [1n, 2n, 1n],
      [1n, 1n, 2n],
    ];
    const sponge = poseidonSponge({
      Fp: Fr,
      t: 3,
      roundsFull: 8,
      roundsPartial: 57,
      sboxPower: 5,
      mds,
      roundConstants: rc,
      rate: 2,
      capacity: 1,
    });
    fc.assert(
      fc.property(
        fc.bigint(0n, Fr.ORDER - 1n),
        fc.bigint(0n, Fr.ORDER - 1n),
        fc.bigint(0n, Fr.ORDER - 1n),
        (a, b, c) => {
          const s1 = sponge();
          const s2 = sponge();
          s1.absorb([a, b]);
          s1.absorb([c]);
          s2.absorb([a, b, c]);
          eql(s1.squeeze(2), s2.squeeze(2));
        }
      ),
      { numRuns: 20 }
    );
  });
});

should.runWhen(import.meta.url);
