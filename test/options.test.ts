import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { describe, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, throws } from 'node:assert';
import * as vm from 'node:vm';
import { eddsa } from '../src/abstract/edwards.ts';
import * as fft from '../src/abstract/fft.ts';
import { hash_to_field } from '../src/abstract/hash-to-curve.ts';
import { Field } from '../src/abstract/modular.ts';
import * as poseidon from '../src/abstract/poseidon.ts';
import { ecdsa, weierstrass } from '../src/abstract/weierstrass.ts';
import { ed25519, ed25519ctx, ed25519_FROST } from '../src/ed25519.ts';
import { ed448 } from '../src/ed448.ts';
import { p256, p256_hasher } from '../src/nist.ts';
import { secp256k1 } from '../src/secp256k1.ts';
import { _getOwnOption, validateObject } from '../src/utils.ts';

// Rule for options bags:
// - own property -> used; absent -> default;
// - inherited from Object.prototype (prototype pollution) -> ignored, never consumed, never throws;
// - inherited from any other prototype -> TypeError.
// Any non-null, non-array object is accepted (class instances, null-prototype, other realms).

const proto = Object.prototype as any;
// Synchronously pollute Object.prototype with `values`, run fn, always restore.
function polluted<T>(values: Record<string, unknown>, fn: () => T): T {
  const keys = Object.keys(values);
  for (const k of keys) if (Object.prototype.hasOwnProperty.call(proto, k)) throw new Error(k);
  try {
    for (const k of keys) proto[k] = values[k];
    return fn();
  } finally {
    for (const k of keys) delete proto[k];
  }
}
const nullProto = (o: Record<string, unknown>) => Object.assign(Object.create(null), o);
const otherRealm = (src: string, ctx: Record<string, unknown> = {}) =>
  vm.runInNewContext('(' + src + ')', ctx);

describe('options: own properties only, Object.prototype pollution ignored', () => {
  should('utils: _getOwnOption / validateObject', () => {
    eql(
      polluted({ flag: 'x' }, () => _getOwnOption({} as any, 'flag')),
      undefined
    );
    eql(
      polluted({ flag: 'x' }, () => _getOwnOption({ flag: true } as any, 'flag')),
      true
    );
    // Polluted optional field of a wrong type is ignored (absent), not consumed / thrown on.
    polluted({ flag: 'x' }, () => validateObject({}, {}, { flag: 'boolean' }));
    // Polluted required field does not satisfy the requirement.
    polluted({ flag: true }, () =>
      throws(() => validateObject({}, { flag: 'boolean' }), TypeError)
    );
    // Inherited from another prototype: rejected, even when undefined.
    throws(() => _getOwnOption(Object.create({ flag: true }), 'flag'), TypeError);
    throws(() => _getOwnOption(Object.create({ flag: undefined }), 'flag'), TypeError);
    throws(() => validateObject(Object.create({ flag: true }), {}, { flag: 'boolean' }), TypeError);
    // Polluted intermediate prototype is not Object.prototype: rejected.
    const mid = Object.create(Object.create({ flag: true }));
    throws(() => _getOwnOption(mid, 'flag'), TypeError);
    class Opts {
      flag = true;
    }
    eql(_getOwnOption(new Opts() as any, 'flag'), true);
    validateObject(new Opts(), { flag: 'boolean' });
    class Getter {
      get flag() {
        return true;
      }
    }
    throws(() => _getOwnOption(new Getter() as any, 'flag'), TypeError);
    eql(_getOwnOption(otherRealm('{ flag: true }'), 'flag'), true);
    validateObject(otherRealm('{ flag: true }'), { flag: 'boolean' });
    eql(_getOwnOption(nullProto({ flag: true }), 'flag'), true);
    validateObject(nullProto({ flag: true }), { flag: 'boolean' });
    throws(() => validateObject(null as any), TypeError);
    validateObject(new Proxy({ flag: true }, {}), { flag: 'boolean' });
    for (const o of [
      new Date(),
      new Map(),
      new Set(),
      /x/,
      new Error('x'),
      Promise.resolve(),
      Object(1),
      Object('s'),
      new ArrayBuffer(1),
      (function () {
        return arguments;
      })(),
      vm.runInNewContext('new Map()'),
    ])
      throws(() => validateObject(o as any), TypeError);
    for (const o of [new Date(), new Map(), Object(1), vm.runInNewContext('new Map()')])
      throws(
        () => ed25519.verify(new Uint8Array(64), new Uint8Array(1), new Uint8Array(32), o as any),
        TypeError
      );
  });

  should('ECDSA sign / verify / recoverPublicKey', () => {
    const msg = Uint8Array.from({ length: 32 }, (_, i) => i);
    const { secretKey, publicKey } = secp256k1.keygen(new Uint8Array(48).fill(1));
    const sig = secp256k1.sign(msg, secretKey);
    const rec = secp256k1.sign(msg, secretKey, { format: 'recovered' });
    const pollution = { lowS: false, prehash: false, format: 'der', extraEntropy: true };
    polluted(pollution, () => {
      eql(secp256k1.sign(msg, secretKey), sig);
      eql(secp256k1.sign(msg, secretKey, {}), sig);
      eql(secp256k1.verify(sig, msg, publicKey), true);
      eql(secp256k1.recoverPublicKey(rec, msg), publicKey);
    });
    // Inherited from a non-Object.prototype object: rejected.
    throws(() => secp256k1.sign(msg, secretKey, Object.create({ prehash: false })), TypeError);
    // Class instance / other realm / null-prototype: own values honoured.
    const noPrehash = secp256k1.sign(msg, secretKey, { prehash: false });
    class SignOpts {
      prehash = false;
    }
    eql(secp256k1.sign(msg, secretKey, new SignOpts()), noPrehash);
    eql(secp256k1.sign(msg, secretKey, otherRealm('{ prehash: false }')), noPrehash);
    eql(secp256k1.sign(msg, secretKey, nullProto({ prehash: false })), noPrehash);
    eql(secp256k1.verify(noPrehash, msg, publicKey, nullProto({ prehash: false })), true);
  });

  should('ECDSA / weierstrass constructors', () => {
    const msg = new Uint8Array(32).fill(7);
    const sk = new Uint8Array(32).fill(3);
    const sig = p256.sign(msg, sk);
    const bad = () => {
      throw new Error('polluted hook consumed');
    };
    polluted(
      {
        lowS: false,
        hmac: bad,
        randomBytes: bad,
        bits2int: bad,
        bits2int_modN: bad,
        // weierstrass extraOpts / createCurveFields
        allowInfinityPoint: true,
        clearCofactor: bad,
        isTorsionFree: bad,
        fromBytes: bad,
        toBytes: bad,
        endo: { beta: 1n, basises: [] },
        Fp: {},
        Fn: {},
      },
      () => {
        const Point = weierstrass(p256.Point.CURVE());
        const curve = ecdsa(Point, sha256);
        eql(curve.sign(msg, sk), sig);
        eql(curve.getPublicKey(sk), p256.getPublicKey(sk));
        eql(curve.verify(sig, msg, curve.getPublicKey(sk)), true);
      }
    );
    throws(() => ecdsa(p256.Point, sha256, Object.create({ lowS: false })), TypeError);
    class EcdsaOpts {
      lowS = false;
    }
    const highS = ecdsa(p256.Point, sha256, { lowS: false });
    eql(ecdsa(p256.Point, sha256, new EcdsaOpts()).sign(msg, sk), highS.sign(msg, sk));
    eql(
      ecdsa(p256.Point, sha256, otherRealm('{ lowS: false }')).sign(msg, sk),
      highS.sign(msg, sk)
    );
    eql(ecdsa(p256.Point, sha256, nullProto({ lowS: false })).sign(msg, sk), highS.sign(msg, sk));
  });

  should('EdDSA sign / verify (context, zip215)', () => {
    const msg = new Uint8Array([1, 2, 3]);
    const sk = new Uint8Array(32).fill(5);
    const pk = ed25519.getPublicKey(sk);
    const sig = ed25519.sign(msg, sk);
    const sk448 = new Uint8Array(57).fill(5);
    const pk448 = ed448.getPublicKey(sk448);
    const sig448 = ed448.sign(msg, sk448);
    const ctx = new Uint8Array([9]);
    const ctxSig = ed25519ctx.sign(msg, sk, { context: ctx });
    polluted({ context: new Uint8Array([1]), zip215: false }, () => {
      eql(ed25519.getPublicKey(sk), pk);
      eql(ed25519.sign(msg, sk), sig);
      eql(ed25519.sign(msg, sk, {}), sig);
      eql(ed25519.verify(sig, msg, pk), true);
      eql(ed25519.verify(sig, msg, pk, {}), true);
      eql(ed448.sign(msg, sk448), sig448);
      eql(ed448.verify(sig448, msg, pk448), true);
      eql(ed25519ctx.sign(msg, sk, { context: ctx }), ctxSig);
      eql(ed25519ctx.verify(ctxSig, msg, pk, { context: ctx }), true);
    });
    throws(() => ed25519ctx.sign(msg, sk, Object.create({ context: ctx })), TypeError);
    throws(() => ed25519.verify(sig, msg, pk, Object.create({ zip215: false })), TypeError);
    class CtxOpts {
      context = ctx;
    }
    eql(ed25519ctx.sign(msg, sk, new CtxOpts()), ctxSig);
    eql(ed25519ctx.sign(msg, sk, otherRealm('{ context: c }', { c: ctx })), ctxSig);
    eql(ed25519ctx.sign(msg, sk, nullProto({ context: ctx })), ctxSig);
    eql(ed25519ctx.verify(ctxSig, msg, pk, nullProto({ context: ctx })), true);
  });

  should('EdDSA constructor', () => {
    const msg = new Uint8Array([1, 2, 3]);
    const sk = new Uint8Array(32).fill(5);
    const bad = () => {
      throw new Error('polluted hook consumed');
    };
    const plain = eddsa(ed25519.Point, sha512);
    const sig = plain.sign(msg, sk);
    polluted(
      {
        domain: bad,
        prehash: bad,
        adjustScalarBytes: bad,
        randomBytes: bad,
        toMontgomery: bad,
        mapToCurve: bad,
      },
      () => {
        const curve = eddsa(ed25519.Point, sha512);
        eql(curve.sign(msg, sk), sig);
        eql(curve.verify(sig, msg, curve.getPublicKey(sk)), true);
      }
    );
    throws(() => eddsa(ed25519.Point, sha512, Object.create({ zip215: true })), TypeError);
  });

  should('hash-to-curve DST / allowEmptyDST', () => {
    const msg = new Uint8Array([1, 2, 3]);
    const def = p256_hasher.hashToCurve(msg).toBytes();
    const defScalar = p256_hasher.hashToScalar(msg);
    const custom = p256_hasher.hashToCurve(msg, { DST: 'custom' }).toBytes();
    polluted({ DST: 'polluted', allowEmptyDST: true, encodeDST: 'polluted', m: 2 }, () => {
      eql(p256_hasher.hashToCurve(msg).toBytes(), def);
      eql(p256_hasher.hashToCurve(msg, {}).toBytes(), def);
      eql(p256_hasher.hashToScalar(msg), defScalar);
      // allowEmptyDST is not consumed from Object.prototype.
      throws(() => p256_hasher.hashToCurve(msg, { DST: '' }));
      const opts = { DST: '', p: 17n, m: 1, k: 128, expand: 'xmd' as const, hash: sha256 };
      throws(() => hash_to_field(msg, 1, opts));
    });
    throws(() => p256_hasher.hashToCurve(msg, Object.create({ DST: 'custom' })), TypeError);
    class DSTOpts {
      DST = 'custom';
    }
    eql(p256_hasher.hashToCurve(msg, new DSTOpts()).toBytes(), custom);
    eql(p256_hasher.hashToCurve(msg, otherRealm("{ DST: 'custom' }")).toBytes(), custom);
    eql(p256_hasher.hashToCurve(msg, nullProto({ DST: 'custom' })).toBytes(), custom);
  });

  should('Field options', () => {
    const pollution = { isLE: true, BITS: 100, modFromBytes: true, allowedLengths: [1, 2, 3] };
    const Fp = polluted(pollution, () => Field(17n));
    eql([Fp.isLE, Fp.BITS, Fp.BYTES], [false, 5, 1]);
    eql(Fp.fromBytes(new Uint8Array([3])), 3n);
    throws(() => Field(17n, Object.create({ isLE: true })), TypeError);
    class FieldOpts {
      isLE = true;
    }
    eql(Field(17n, new FieldOpts()).isLE, true);
    eql(Field(17n, otherRealm('{ isLE: true }')).isLE, true);
    eql(Field(17n, nullProto({ isLE: true })).isLE, true);
  });

  should('FFTCore options', () => {
    const F = Field(17n);
    const roots = fft.rootsOfUnity(F, 3n).roots(2);
    const input = [1n, 2n, 3n, 4n];
    const def = fft.FFTCore(F, { N: 4, roots, dit: true })(input.slice());
    polluted({ skipStages: 1, brp: false, invertButterflies: true }, () =>
      eql(fft.FFTCore(F, { N: 4, roots, dit: true })(input.slice()), def)
    );
    throws(
      () =>
        fft.FFTCore(F, Object.assign(Object.create({ brp: false }), { N: 4, roots, dit: true })),
      TypeError
    );
    const noBrp = fft.FFTCore(F, { N: 4, roots, dit: true, brp: false })(input.slice());
    const otherOpts = otherRealm('{ N: 4, roots: r, dit: true, brp: false }', { r: roots });
    eql(fft.FFTCore(F, otherOpts)(input.slice()), noBrp);
    const nullOpts = nullProto({ N: 4, roots, dit: true, brp: false });
    eql(fft.FFTCore(F, nullOpts as any)(input.slice()), noBrp);
  });

  should('poseidon options', () => {
    const Fp = Field(17n);
    const base = { Fp, t: 2, roundsFull: 8, roundsPartial: 8 };
    const constants = poseidon.grainGenConstants(base);
    const opts = { ...base, ...constants, sboxPower: 3 };
    const def = poseidon.poseidon(opts)([1n, 2n]);
    polluted({ isSboxInverse: true, reversePartialPowIdx: true, sboxPower: 5 }, () => {
      eql(poseidon.grainGenConstants(base), constants);
      eql(poseidon.poseidon(opts)([1n, 2n]), def);
    });
    throws(
      () => poseidon.poseidon(Object.assign(Object.create({ reversePartialPowIdx: true }), opts)),
      TypeError
    );
    eql(poseidon.poseidon(nullProto(opts) as any)([1n, 2n]), def);
  });

  should('FROST DKG state', () => {
    const frost = ed25519_FROST;
    const signers = { min: 2, max: 2 };
    const alice = frost.DKG.round1(frost.Identifier.fromNumber(1), signers);
    const bob = frost.DKG.round1(frost.Identifier.fromNumber(2), signers);
    const pollution = { round2Cache: { polluted: true }, round1Cache: [], step: 3 };
    const res = polluted(pollution, () => frost.DKG.round2(alice.secret, [bob.public]));
    eql(Object.keys(res), [bob.public.identifier]);
  });
});

should.runWhen(import.meta.url);
