import { blake2b, blake2s } from '@noble/hashes/blake2.js';
import { blake3 } from '@noble/hashes/blake3.js';
import { sha224, sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import {
  kt128,
  kt256,
  parallelhash128,
  parallelhash256,
  turboshake128,
  turboshake256,
} from '@noble/hashes/sha3-addons.js';
import { sha3_224, sha3_256, sha3_384, sha3_512, shake128, shake256 } from '@noble/hashes/sha3.js';
import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, throws } from 'node:assert';
import { randomBytes } from 'node:crypto';
import { ecdh, ecdsa, weierstrass } from '../src/abstract/weierstrass.ts';
import { bn254 } from '../src/bn254.ts';
import { brainpoolP256r1, brainpoolP384r1, brainpoolP512r1 } from '../src/misc.ts';
import { p256, p384, p521 } from '../src/nist.ts';
import { secp256k1 } from '../src/secp256k1.ts';
import { p192, p224 } from './_more-curves.helpers.ts';

const ECDSA = {
  P192: p192,
  P224: p224,
  P256: p256,
  P384: p384,
  P521: p521,
  secp256k1,
  brainpoolP256r1,
  brainpoolP384r1,
  brainpoolP512r1,
};

it('ECDSA factory does not inherit options from an own __proto__ key', () => {
  const opts = { ['__proto__']: { lowS: false } };
  const curve = ecdsa(p256.Point, sha256, opts);
  const { secretKey, publicKey } = p256.keygen();
  const msg = Uint8Array.of(1, 2, 3);
  const sig = curve.Signature.fromBytes(curve.sign(msg, secretKey, { lowS: true }));
  const high = new curve.Signature(sig.r, curve.Point.Fn.neg(sig.s));
  eql(curve.verify(high.toBytes(), msg, publicKey), false);
});

const HASHES = {
  sha224,
  sha256,
  sha384,
  sha512,
  sha3_224,
  sha3_256,
  sha3_384,
  sha3_512,
  shake128,
  shake256,
  blake2b,
  blake2s,
  blake3,
  kt128,
  kt256,
  parallelhash128,
  parallelhash256,
  turboshake128,
  turboshake256,
};

const cleanObj = (o) => {
  const res = {};
  for (const k in o) {
    if (o[k] !== undefined) res[k] = o[k];
  }
  return res;
};

const testSig = (C, opts = {}) => {
  const alice = C.keygen();
  const bob = C.keygen();
  const msg = randomBytes(10);

  const aliceSig = C.sign(msg, alice.secretKey, opts);
  const bobSig = C.sign(msg, bob.secretKey, opts);

  eql(C.verify(aliceSig, msg, alice.publicKey, opts), true);
  eql(C.verify(bobSig, msg, alice.publicKey, opts), false);

  eql(C.verify(aliceSig, msg, bob.publicKey, opts), false);
  eql(C.verify(bobSig, msg, bob.publicKey, opts), true);
  if (opts.format === 'recovered') {
    eql(C.recoverPublicKey(aliceSig, msg, opts), alice.publicKey);
    eql(C.recoverPublicKey(bobSig, msg, opts), bob.publicKey);
  } else {
    throws(() => C.recoverPublicKey(aliceSig, msg, opts));
    throws(() => C.recoverPublicKey(bobSig, msg, opts));
  }
};

describe('ECDSA', () => {
  for (const name in ECDSA) {
    const C = ECDSA[name];
    describe(name, () => {
      it('signing options, ECDH, hashes, and curve opts', () => {
        // pretty slow, but tests if some combination don't work together.
        for (const format of ['compact', 'recovered', 'der', undefined]) {
          for (const prehash of [true, false, undefined]) {
            for (const lowS of [true, false, undefined]) {
              testSig(C, { format, prehash, lowS });
              if (format === undefined || prehash === undefined || lowS === undefined) {
                testSig(C, cleanObj({ format, prehash, lowS }));
              }
            }
          }
        }

        // would be nice to test inside 'opts', but it is too slow :(
        for (const extraEntropy of [true, false, undefined, randomBytes(9), randomBytes(32)]) {
          testSig(C, { extraEntropy });
          if (extraEntropy === undefined) {
            testSig(C, cleanObj({ extraEntropy }));
          }
        }

        const alice = C.keygen();
        const bob = C.keygen();
        const aliceShared = C.getSharedSecret(alice.secretKey, bob.publicKey);
        const bobShared = C.getSharedSecret(bob.secretKey, alice.publicKey);
        eql(aliceShared, bobShared);
        const DH = ecdh(C.Point);
        eql(aliceShared, DH.getSharedSecret(alice.secretKey, bob.publicKey));
        eql(bobShared, DH.getSharedSecret(bob.secretKey, alice.publicKey));

        // Test re-definition: verify that it  works with various hashes
        for (const h in HASHES) {
          const hash = HASHES[h];
          const CH = ecdsa(C.Point, hash);
          testSig(CH);
        }

        // Re-definition with different opts
        for (const lowS of [true, false, undefined]) {
          const CO = ecdsa(C.Point, C.hash, { lowS });
          testSig(CO);
        }
      });
    });
  }

  it('verify() binds recovered signatures to their recovery id', () => {
    const msg = Uint8Array.from({ length: 32 }, (_, i) => i);
    const secretKey = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
    const publicKey = p256.getPublicKey(secretKey);
    const sig = p256.sign(msg, secretKey, { prehash: false, format: 'recovered' });
    const compact = sig.slice(1);
    const der = p256.Signature.fromBytes(sig, 'recovered').toBytes('der');

    eql(p256.verify(sig, msg, publicKey, { prehash: false, format: 'recovered' }), true);
    eql(p256.verify(compact, msg, publicKey, { prehash: false, format: 'compact' }), true);
    eql(p256.verify(der, msg, publicKey, { prehash: false, format: 'der' }), true);

    const wrongRecovery = sig.slice();
    wrongRecovery[0] ^= 1;
    eql(p256.verify(wrongRecovery, msg, publicKey, { prehash: false, format: 'recovered' }), false);
  });

  it('verify() rejects r >= p on curves where n > p', () => {
    // secp160k1 has n > p (negative Frobenius trace), so Signature permits p <= r < n,
    // which can never equal R.x mod n because 0 <= R.x < p < n.
    const P160 = weierstrass({
      p: 0xfffffffffffffffffffffffffffffffeffffac73n,
      n: 0x0100000000000000000001b8fa16dfab9aca16b6b3n,
      h: 1n,
      a: 0n,
      b: 7n,
      Gx: 0x3b4c382ce37aa192a4019e763036f4f5dd4d7ebbn,
      Gy: 0x938cf935318fdced6bc28286531733c3f03c4feen,
    });
    const secp160k1 = ecdsa(P160, sha256);
    // Construct R = (3, y) with R.x = 3 < n - p, P = R - G, r = 3 + p (valid in [1, n-1]),
    // s = n - r (lowS), h = r -> u1 = n - 1, u2 = n - 1 -> u1*G + u2*P = -R with (-R).x = 3.
    const x = 3n;
    const R = P160.fromAffine({ x, y: P160.Fp.sqrt(P160.Fp.add(P160.Fp.pow(x, 3n), 7n)) });
    R.assertValidity();
    const pub = R.subtract(P160.BASE).toBytes();
    const r = R.x + P160.Fp.ORDER;
    const s = P160.Fn.ORDER - r;
    const sig = new secp160k1.Signature(r, s);
    const msgHash = P160.Fn.toBytes(r);
    eql(secp160k1.verify(sig.toBytes('compact'), msgHash, pub, { prehash: false }), false);
    eql(
      secp160k1.verify(sig.toBytes('der'), msgHash, pub, { prehash: false, format: 'der' }),
      false
    );
    // Sanity check: a real signature on the same n > p curve verifies cleanly.
    const keys = secp160k1.keygen();
    const realMsg = new Uint8Array(20).fill(5);
    const realSig = secp160k1.sign(realMsg, keys.secretKey);
    eql(secp160k1.verify(realSig, realMsg, keys.publicKey), true);
  });

  it('sign(), verify() and recoverPublicKey() reject inherited options', () => {
    const msg = Uint8Array.from({ length: 32 }, (_, i) => i);
    const { secretKey, publicKey } = secp256k1.keygen(new Uint8Array(48).fill(1));
    const sig = secp256k1.sign(msg, secretKey, { format: 'recovered' });
    const compact = sig.slice(1);
    const protos = [{ lowS: false }, { prehash: false }, { format: 'der' }, { extraEntropy: true }];
    for (const proto of protos) {
      const opts = Object.create(proto);
      throws(() => secp256k1.sign(msg, secretKey, opts), TypeError);
      throws(() => secp256k1.verify(compact, msg, publicKey, opts), TypeError);
      throws(() => secp256k1.recoverPublicKey(sig, msg, opts), TypeError);
    }
    // JSON-parsed __proto__ used as a prototype: no own keys, inherited prehash.
    // Set explicitly: Deno disables the Object.prototype.__proto__ setter that Object.assign() uses.
    const parsed = JSON.parse('{"__proto__":{"prehash":false}}');
    const fromJson = Object.setPrototypeOf({}, parsed['__proto__']);
    eql(Object.keys(fromJson), []);
    throws(() => secp256k1.verify(compact, msg, publicKey, fromJson), TypeError);
    eql(secp256k1.verify(compact, msg, publicKey, Object.create(null)), true);
    // Inherited from a non-Object.prototype object: rejected even when undefined
    throws(
      () => secp256k1.verify(compact, msg, publicKey, Object.create({ prehash: undefined })),
      TypeError
    );
  });
});

describe('weierstrass ECDH', () => {
  const makeDh = () =>
    ecdh(weierstrass({ p: 17n, n: 257n, h: 1n, a: 2n, b: 2n, Gx: 5n, Gy: 1n }), {
      randomBytes: (len = 0) => new Uint8Array(len).fill(7),
    });

  it('argument-order guards and randomSecretKey lengths', () => {
    const alice = p521.utils.randomSecretKey();
    const bob = p521.utils.randomSecretKey();
    const alicePub = p521.getPublicKey(alice);
    const bobPub = p521.getPublicKey(bob);
    throws(() => p521.getSharedSecret(alicePub, bobPub), /first arg must be private key/);
    throws(() => p521.getSharedSecret(alicePub, bob), /first arg must be private key/);
    throws(() => p521.getSharedSecret(alice, bob), /second arg must be public key/);

    const dh = makeDh();
    const seed = new Uint8Array(dh.lengths.seed).fill(7);
    const secretKey = dh.utils.randomSecretKey(seed);
    eql(secretKey.length, dh.lengths.secretKey);
    eql(dh.utils.isValidSecretKey(secretKey), true);

    const randomSecretKey = dh.utils.randomSecretKey();
    eql(randomSecretKey.length, dh.lengths.secretKey);
    eql(dh.utils.isValidSecretKey(randomSecretKey), true);
  });
});

describe('ECDSA nonce-blinding RNG probe', () => {
  const msg = new Uint8Array(32).fill(1);

  it('RNG broken at construction downgrades to invertCt; signatures value-identical', () => {
    const keys = p256.keygen();
    const want = p256.sign(msg, keys.secretKey); // RFC 6979 deterministic, blinded path
    const throwingRng = () => {
      throw new Error('no entropy');
    };
    const nullRng = (() => null) as never as (len?: number) => Uint8Array;
    const shortRng = () => new Uint8Array(3);
    for (const rng of [throwingRng, nullRng, shortRng]) {
      // probe fails -> k2sig falls back to Fermat inversion; blinding is value-identical,
      // so the downgraded signature must match the blinded one bit-for-bit
      const C = ecdsa(p256.Point, sha256, { randomBytes: rng as never });
      eql(C.sign(msg, keys.secretKey), want, `downgraded sign matches (${rng.name})`);
      eql(C.verify(want, msg, keys.publicKey), true);
    }
  });

  it('rogue RNG misbehaving after a good probe makes sign() fail closed', () => {
    // A stateful RNG can always behave while probed and misbehave later; that case must
    // throw (per-call validation), never silently drop the nonce blinding.
    const keys = p256.keygen();
    let calls = 0;
    const rogue = ((len = 0) => {
      calls++;
      if (calls === 1) return randomBytes(len); // pass the probe
      return null; // garbage afterwards
    }) as never as (len?: number) => Uint8Array;
    const C = ecdsa(p256.Point, sha256, { randomBytes: rogue });
    throws(() => C.sign(msg, keys.secretKey));
    eql(calls >= 2, true, 'rogue RNG was actually consulted after the probe');
  });
});

it('recovered-signature support is not rejected for a valid h=2 curve just because 2n < p', () => {
  const curve = ecdsa(
    weierstrass({
      p: 7n,
      a: 1n,
      b: 3n,
      n: 3n,
      h: 2n,
      Gx: 6n,
      Gy: 1n,
    }),
    sha256
  );
  const compact = Array.from(new curve.Signature(1n, 1n).toBytes());
  const recovered = (() => {
    try {
      return Array.from(new curve.Signature(1n, 1n).addRecoveryBit(0).toBytes('recovered'));
    } catch (error) {
      return `ERR:${(error as Error).message}`;
    }
  })();
  eql(compact, [1, 1]);
  eql(recovered, [0, 1, 1]);
});

it('ECDSA rejects identity public keys even when the point decoder permits infinity', () => {
  const curve = ecdsa(bn254.G1.Point, sha256);
  const message = Uint8Array.of(1);
  const r = curve.Point.Fn.create(curve.Point.BASE.toAffine().x);
  const forged = new curve.Signature(r, 1n).toBytes('compact');
  eql(
    curve.verify(forged, message, Uint8Array.of(0), { prehash: false, format: 'compact' }),
    false
  );
  eql(curve.utils.isValidPublicKey(Uint8Array.of(0)), false);
});

it('ECDSA option-bag APIs reject primitive opts values', () => {
  const msg = Uint8Array.from({ length: 32 }, (_, i) => i);
  for (const C of Object.values(ECDSA)) {
    const sk = C.utils.randomSecretKey();
    const pk = C.getPublicKey(sk);
    const sig = C.sign(msg, sk);
    const rec = C.sign(msg, sk, { format: 'recovered' });
    throws(() => C.sign(msg, sk, 1 as any));
    throws(() => C.verify(sig, msg, pk, 1 as any));
    throws(() => C.recoverPublicKey(rec, msg, 1 as any));
  }
});

it('ECDSA rejects null options, null option values and non-boolean flags', () => {
  const msg = Uint8Array.from({ length: 32 }, (_, i) => i);
  for (const C of Object.values(ECDSA)) {
    const sk = C.utils.randomSecretKey();
    const pk = C.getPublicKey(sk);
    const sig = C.sign(msg, sk);
    const rec = C.sign(msg, sk, { format: 'recovered' });
    throws(() => C.sign(msg, sk, null as any), TypeError);
    throws(() => C.verify(sig, msg, pk, null as any), TypeError);
    throws(() => C.recoverPublicKey(rec, msg, null as any), TypeError);
    for (const bad of [null, 0, 1, 'true']) {
      throws(() => C.sign(msg, sk, { lowS: bad as any }), TypeError);
      throws(() => C.sign(msg, sk, { prehash: bad as any }), TypeError);
      throws(() => C.verify(sig, msg, pk, { lowS: bad as any }), TypeError);
      throws(() => C.verify(sig, msg, pk, { prehash: bad as any }), TypeError);
      throws(() => C.getPublicKey(sk, bad as any), TypeError);
      throws(() => C.getSharedSecret(sk, pk, bad as any), TypeError);
      throws(() => C.utils.isValidPublicKey(pk, bad as any), TypeError);
      throws(() => C.Point.BASE.toBytes(bad as any), TypeError);
      throws(() => C.Point.BASE.precompute(4, bad as any), TypeError);
    }
    throws(() => C.sign(msg, sk, { format: null as any }), TypeError);
    throws(() => C.sign(msg, sk, { extraEntropy: null as any }), TypeError);
    throws(() => C.sign(msg, sk, { extraEntropy: 1 as any }), TypeError);
    throws(() => C.verify(sig, msg, pk, { format: null as any }), TypeError);
    throws(() => C.verify(sig, msg, pk, { format: 'raw' as any }), RangeError);
    throws(() => C.Point.BASE.precompute('4' as any), TypeError);
    throws(() => C.Point.BASE.precompute(-1), RangeError);
    throws(() => C.Point.BASE.precompute(1.5), RangeError);
  }
});

it('ECDSA verify throws on misuse and returns false on undecodable inputs', () => {
  const msg = Uint8Array.from({ length: 32 }, (_, i) => i);
  for (const C of Object.values(ECDSA)) {
    const sk = C.utils.randomSecretKey();
    const pk = C.getPublicKey(sk);
    const pkU = C.getPublicKey(sk, false);
    const sig = C.sign(msg, sk);
    eql(C.verify(sig, msg, pk), true);
    eql(C.verify(sig, msg, pkU), true);
    // Wrong types and wrong total lengths throw.
    throws(() => C.verify('00' as any, msg, pk), TypeError);
    throws(() => C.verify(sig, 'msg' as any, pk), TypeError);
    throws(() => C.verify(sig, msg, 'pk' as any), TypeError);
    throws(() => C.verify(sig.subarray(1), msg, pk), RangeError);
    throws(() => C.verify(sig, msg, pk.subarray(1)), RangeError);
    throws(() => C.verify(sig, msg, new Uint8Array(pk.length + 1)), RangeError);
    // Correctly sized inputs that fail to decode return false.
    eql(C.verify(new Uint8Array(sig.length).fill(0xff), msg, pk), false);
    eql(C.verify(new Uint8Array(sig.length), msg, pk), false);
    const badPrefix = pk.slice();
    badPrefix[0] = 0x05;
    eql(C.verify(sig, msg, badPrefix), false);
    eql(C.verify(sig, msg, new Uint8Array(pk.length).fill(0xff)), false);
    eql(C.verify(new Uint8Array(8), msg, pk, { format: 'der' }), false);
    // Validity predicates still return false for malformed keys.
    eql(C.utils.isValidPublicKey(new Uint8Array(5)), false);
    eql(C.utils.isValidPublicKey(pk, false), false);
  }
});

it('weierstrass invalid point encodings throw RangeError', () => {
  const { Point } = p256;
  const pk = Point.BASE.toBytes();
  const offCurve = Point.BASE.toBytes(false);
  offCurve[offCurve.length - 1] ^= 1;
  throws(() => Point.fromBytes(offCurve), RangeError);
  throws(() => Point.fromBytes(new Uint8Array(pk.length).fill(0xff)), RangeError);
  throws(() => Point.fromBytes(pk.subarray(1)), RangeError);
  throws(() => Point.ZERO.assertValidity(), RangeError);
  throws(() => Point.ZERO.toBytes(), RangeError);
});

it.runWhen(import.meta.url);
