import { bytesToHex } from '@noble/hashes/utils.js';
import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, throws } from 'node:assert';
import { jsonGZ } from './utils.ts';
// Generic tests for all curves in package
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { shake128, shake256 } from '@noble/hashes/sha3.js';
import {
  _DST_scalar,
  createHasher,
  expand_message_xmd,
  expand_message_xof,
  hash_to_field,
  isogenyMap,
  mapToCurveSimpleSWU,
  SWUFpSqrtRatio,
} from '../src/abstract/hash-to-curve.ts';
import { Field } from '../src/abstract/modular.ts';
import { weierstrass } from '../src/abstract/weierstrass.ts';
import { bls12_381 } from '../src/bls12-381.ts';
import { ed25519_hasher, ristretto255_hasher } from '../src/ed25519.ts';
import { decaf448_hasher, ed448_hasher } from '../src/ed448.ts';
import * as nist from '../src/nist.ts';
import { secp256k1_hasher } from '../src/secp256k1.ts';
import { asciiToBytes } from '../src/utils.ts';
const PREFIX = './vectors/acvp-vectors/rfc/9380-hash-to-curve/';
const vector = (name) => jsonGZ(PREFIX + name + '.json.gz');

function testExpandXMD(hash, name) {
  it(name, () => {
    const vectors = vector(name);
    for (let i = 0; i < vectors.tests.length; i++) {
      const t = vectors.tests[i];
      const p = expand_message_xmd(
        asciiToBytes(t.msg),
        asciiToBytes(vectors.DST),
        Number.parseInt(t.len_in_bytes),
        hash
      );
      eql(bytesToHex(p), t.uniform_bytes);
    }
  });
}

function testExpandXOF(hash, name) {
  it(name, () => {
    const vectors = vector(name);
    for (let i = 0; i < vectors.tests.length; i++) {
      const t = vectors.tests[i];
      const p = expand_message_xof(
        asciiToBytes(t.msg),
        asciiToBytes(vectors.DST),
        Number.parseInt(t.len_in_bytes),
        vectors.k,
        hash
      );
      eql(bytesToHex(p), t.uniform_bytes, i.toString());
    }
  });
}

function stringToFp(s) {
  // bls-G2 support
  if (s.includes(',')) {
    const [c0, c1] = s.split(',').map(BigInt);
    return { c0, c1 };
  }
  return BigInt(s);
}

function testCurve(hasher, roName, nuName) {
  it(roName, () => {
    const ro = vector(roName);
    for (let i = 0; i < ro.vectors.length; i++) {
      const t = ro.vectors[i];
      const p = hasher
        .hashToCurve(asciiToBytes(t.msg), {
          DST: ro.dst,
        })
        .toAffine();
      eql(p.x, stringToFp(t.P.x), 'Px');
      eql(p.y, stringToFp(t.P.y), 'Py');
    }
  });
  it(nuName, () => {
    const nu = vector(nuName);
    for (let i = 0; i < nu.vectors.length; i++) {
      const t = nu.vectors[i];
      const p = hasher
        .encodeToCurve(asciiToBytes(t.msg), {
          DST: nu.dst,
        })
        .toAffine();
      eql(p.x, stringToFp(t.P.x), 'Px');
      eql(p.y, stringToFp(t.P.y), 'Py');
    }
  });
}

describe('RFC9380 hash-to-curve', () => {
  it('helpers and wrappers reject empty DST', () => {
    const msg = new Uint8Array([1, 2, 3]);
    const err = (fn: () => unknown) => {
      try {
        fn();
        return 'ok';
      } catch (e) {
        return String(e);
      }
    };
    eql(
      {
        decaf448: err(() => decaf448_hasher.hashToCurve(msg, { DST: '' })),
        ed448: err(() => ed448_hasher.hashToCurve(msg, { DST: '' })),
        p256: err(() => nist.p256_hasher.hashToCurve(msg, { DST: '' })),
        p384: err(() => nist.p384_hasher.hashToCurve(msg, { DST: '' })),
        p521: err(() => nist.p521_hasher.hashToCurve(msg, { DST: '' })),
        ristretto255: err(() => ristretto255_hasher.hashToCurve(msg, { DST: '' })),
        secp256k1: err(() => secp256k1_hasher.hashToCurve(msg, { DST: '' })),
        xmd: err(() => expand_message_xmd(msg, new Uint8Array([]), 32, sha256)),
        xof: err(() => expand_message_xof(msg, new Uint8Array([]), 32, 128, shake128)),
      },
      {
        decaf448: 'Error: DST must be non-empty',
        ed448: 'Error: DST must be non-empty',
        p256: 'Error: DST must be non-empty',
        p384: 'Error: DST must be non-empty',
        p521: 'Error: DST must be non-empty',
        ristretto255: 'Error: DST must be non-empty',
        secp256k1: 'Error: DST must be non-empty',
        xmd: 'Error: DST must be non-empty',
        xof: 'Error: DST must be non-empty',
      }
    );
  });

  it('allowEmptyDST opts out of the non-empty DST check', () => {
    const msg = Uint8Array.of(0x8e);
    const opts = { DST: new Uint8Array(0), allowEmptyDST: true };
    // blst hashes an empty DST; vectors from Plutus conformance tests bls12_381_G{1,2}_hashToGroup
    eql(
      bls12_381.G1.hashToCurve(msg, opts).toHex(),
      '9019067bf1fa5b2a7a40fb31a70c66f25a3de7e3ef42f8365c9b7963dc01e15a2e086df6d1a181b1d12811a520440909'
    );
    eql(
      bls12_381.G2.hashToCurve(msg, opts).toHex(),
      '8785334bbccf9f7a1bc656fcbcaf9901521cc09a076ff69d40e467082b605d668219747dfec37c798c97b2c7f28ec90117c4ccfc54ef3cc3c0038951c4969a3c0b3fb842a78103586657428ab38d719c9d3314de566cd95540aaccf7afd48821'
    );
    eql(
      bls12_381.G1.hashToCurve(msg, { DST: '', allowEmptyDST: true }),
      bls12_381.G1.hashToCurve(msg, opts)
    );
    eql(expand_message_xmd(msg, new Uint8Array(0), 32, sha256, true).length, 32);
    eql(expand_message_xof(msg, new Uint8Array(0), 32, 128, shake128, true).length, 32);
    // Wrappers outside createHasher must forward the flag too
    for (const hasher of [
      nist.p256_hasher,
      secp256k1_hasher,
      ed25519_hasher,
      ed448_hasher,
      ristretto255_hasher,
      decaf448_hasher,
    ]) {
      hasher.hashToCurve(msg, opts);
      hasher.hashToScalar(msg, opts);
      if ('encodeToCurve' in hasher) hasher.encodeToCurve(msg, opts);
    }
    bls12_381.G1.encodeToCurve(msg, opts);
    // Suite defaults are validated when the hasher is built, not on first use
    throws(() =>
      createHasher(nist.p256.Point, () => nist.p256.Point.BASE.toAffine(), {
        DST: 'DST',
        p: nist.p256.Point.Fp.ORDER,
        m: 1,
        k: 128,
        expand: 'xmd',
        hash: sha256,
        allowEmptyDST: 'yes' as any,
      })
    );
    throws(() => bls12_381.G1.hashToCurve(msg, { DST: new Uint8Array(0), allowEmptyDST: false }));
    throws(() => expand_message_xmd(msg, new Uint8Array(0), 32, sha256, 1 as any));
    throws(() =>
      bls12_381.G1.hashToCurve(msg, { DST: new Uint8Array(0), allowEmptyDST: 1 as any })
    );
  });

  it('per-call allowEmptyDST must be an own property', () => {
    const msg = Uint8Array.of(0x8e);
    const options = Object.assign(Object.create({ allowEmptyDST: true }), { DST: '' });
    const expected = /allowEmptyDST.*expected own property/;
    for (const hasher of [bls12_381.G1, ristretto255_hasher, decaf448_hasher]) {
      throws(() => hasher.hashToCurve(msg, options), expected);
      throws(() => hasher.hashToScalar(msg, options), expected);
    }
    throws(() => bls12_381.G1.encodeToCurve(msg, options), expected);
  });

  it('createHasher default snapshots and option validation', () => {
    const msg = Uint8Array.of(7, 8, 9);
    const dst = Uint8Array.of(1, 2, 3);
    const snapshotDefaults = {
      DST: dst,
      p: nist.p256.Point.Fp.ORDER,
      m: 1,
      k: 128,
      expand: 'xmd' as const,
      hash: sha256,
    };
    const snapshotHasher = createHasher(
      nist.p256.Point,
      () => nist.p256.Point.BASE.toAffine(),
      snapshotDefaults
    );
    const before = snapshotHasher.hashToCurve(msg).toHex();
    dst[0] = 9;
    const exported = snapshotHasher.defaults;
    exported.DST[0] = 8;
    eql(Object.isFrozen(snapshotDefaults), false, 'caller defaults stay mutable');
    eql(Object.isFrozen(exported), true, 'exported defaults freeze');
    eql(snapshotHasher.defaults.DST, Uint8Array.of(1, 2, 3), 'DST snapshot');
    eql(snapshotHasher.hashToCurve(msg).toHex(), before, 'snapshot output');

    const encodeMsg = Uint8Array.of(1, 2, 3);
    const defaults = {
      DST: 'DST',
      encodeDST: '',
      p: nist.p256.Point.Fp.ORDER,
      m: 1,
      k: 128,
      expand: 'xmd' as const,
      hash: sha256,
    };
    const hasher = createHasher(nist.p256.Point, () => nist.p256.Point.BASE.toAffine(), defaults);
    throws(() => hasher.encodeToCurve(encodeMsg), /DST/);
    const invalidEncodeDST = createHasher(nist.p256.Point, () => nist.p256.Point.BASE.toAffine(), {
      ...defaults,
      DST: 'fallback',
      encodeDST: null as never,
    });
    throws(() => invalidEncodeDST.encodeToCurve(encodeMsg), /DST/);

    const tupleDefaults = {
      DST: 'DST',
      p: nist.p256.Point.Fp.ORDER,
      m: 2,
      k: 128,
      expand: 'xmd' as const,
      hash: sha256,
    };
    const tupleHasher = createHasher(
      nist.p256.Point,
      () => nist.p256.Point.BASE.toAffine(),
      tupleDefaults
    );
    throws(() => tupleHasher.mapToCurve([1n]), /2/);
    throws(() => tupleHasher.mapToCurve([1n, 2n, 3n]), /2/);

    const scalarMsg = Uint8Array.of(1, 2, 3, 4);
    const suites = [
      ['p256_hasher', nist.p256_hasher],
      ['ristretto255_hasher', ristretto255_hasher],
      ['decaf448_hasher', decaf448_hasher],
    ] as const;
    eql(typeof _DST_scalar, 'string');
    const baseline = suites.map(([name, item]) => [name, item.hashToScalar(scalarMsg).toString()]);
    const explicit = suites.map(([name, item]) => [
      name,
      item.hashToScalar(scalarMsg, { DST: _DST_scalar }).toString(),
    ]);
    eql(baseline, explicit, '_DST_scalar explicit matches default');
    eql(_DST_scalar, 'HashToScalar-');

    const pinMsg = Uint8Array.of(1, 2, 3);
    const expected = nist.p256_hasher.hashToScalar(pinMsg, { DST: 'DST' });
    const actual = nist.p256_hasher.hashToScalar(pinMsg, { DST: 'DST', p: 1n, m: 2 } as never);
    eql(actual, expected, 'scalar field pins');

    // Per-call options are H2CDSTOpts: off-type extra keys must not replace suite parameters.
    const offType = { DST: 'DST', p: 17n, m: 2, k: 0, hash: sha512, expand: 'xof' } as never;
    eql(
      nist.p256_hasher.hashToCurve(pinMsg, offType).toHex(),
      nist.p256_hasher.hashToCurve(pinMsg, { DST: 'DST' }).toHex(),
      'hashToCurve ignores off-type suite overrides'
    );
    eql(
      nist.p256_hasher.encodeToCurve(pinMsg, offType).toHex(),
      nist.p256_hasher.encodeToCurve(pinMsg, { DST: 'DST' }).toHex(),
      'encodeToCurve ignores off-type suite overrides'
    );
    eql(
      nist.p256_hasher.hashToScalar(pinMsg, offType),
      expected,
      'hashToScalar ignores off-type suite overrides'
    );
  });

  it('per-call options must be an object', () => {
    const msg = Uint8Array.of(1, 2, 3);
    const DST = 'QUUX-V01-CS02-with-expander-SHA256-128';
    // A DST passed positionally (the bls `hash(msg, DST)` form) must throw, not pick the default.
    for (const hasher of [nist.p256_hasher, ristretto255_hasher, decaf448_hasher]) {
      for (const bad of [DST, asciiToBytes(DST), [DST], null, 1, true]) {
        throws(() => hasher.hashToCurve(msg, bad as never), TypeError);
        throws(() => hasher.hashToScalar(msg, bad as never), TypeError);
      }
    }
    throws(() => nist.p256_hasher.encodeToCurve(msg, DST as never), TypeError);
    throws(() => nist.p256_hasher.encodeToCurve(msg, asciiToBytes(DST) as never), TypeError);
    // Explicit empty / wrong-type DST inside the object still reaches normDST.
    throws(() => nist.p256_hasher.hashToCurve(msg, { DST: '' }), /DST/);
    throws(() => ristretto255_hasher.hashToCurve(msg, { DST: 5 as never }), TypeError);
    // `null` is never a default: neither for the options bag nor for an individual option.
    const hashers = [nist.p256_hasher, secp256k1_hasher, ed25519_hasher, ed448_hasher];
    for (const hasher of [...hashers, ristretto255_hasher, decaf448_hasher]) {
      for (const fn of ['hashToCurve', 'hashToScalar', 'encodeToCurve'] as const) {
        if (!(hasher as any)[fn]) continue;
        const f = (m: Uint8Array, o: unknown) => (hasher as any)[fn](m, o);
        throws(() => f(msg, null), TypeError);
        throws(() => f(msg, { DST: null }), TypeError);
        throws(() => f(msg, { DST, allowEmptyDST: null }), TypeError);
        throws(() => f(msg, { DST, allowEmptyDST: 1 }), TypeError);
      }
    }
    throws(() => bls12_381.longSignatures.hash(msg, null as never), TypeError);
  });

  describe('expand_message_xmd', () => {
    testExpandXMD(sha256, 'expand_message_xmd_SHA256_38');
    testExpandXMD(sha256, 'expand_message_xmd_SHA256_256');
    testExpandXMD(sha512, 'expand_message_xmd_SHA512_38');
    it('maximum ell and invalid hash guards', () => {
      const out = expand_message_xmd(new Uint8Array([1, 2, 3]), new Uint8Array([4]), 8160, sha256);
      eql(out.length, 8160, 'maximum ell');

      const noBlockLen = Object.assign((msg: Uint8Array) => sha256(msg), {
        outputLen: sha256.outputLen,
      });
      throws(
        () => expand_message_xmd(new Uint8Array([1]), 'DST', 32, noBlockLen as never),
        /blockLen/
      );
      const m = new Uint8Array([1]);
      for (const bad of [-1, NaN, 1.5, 2 ** 53, 65536, 8161])
        throws(() => expand_message_xmd(m, 'DST', bad, sha256), RangeError);
      throws(() => expand_message_xmd(m, 'DST', '32' as never, sha256), TypeError);
      throws(() => expand_message_xmd(m, 'DST', 32, sha256, 1 as never), TypeError);
      throws(() => expand_message_xmd(m, 'DST', 32, sha256, null as never), TypeError);
    });
  });
  describe('expand_message_xof', () => {
    testExpandXOF(shake128, 'expand_message_xof_SHAKE128_36');
    testExpandXOF(shake128, 'expand_message_xof_SHAKE128_256');
    testExpandXOF(shake256, 'expand_message_xof_SHAKE256_36');
    it('invalid lenInBytes and k guards', () => {
      const m = new Uint8Array([1]);
      for (const bad of [-1, NaN, 1.5, 2 ** 53]) {
        throws(() => expand_message_xof(m, 'DST', bad, 128, shake128), RangeError);
        throws(() => expand_message_xof(m, 'DST', 32, bad, shake128), RangeError);
      }
      throws(() => expand_message_xof(m, 'DST', '32' as never, 128, shake128), TypeError);
      throws(() => expand_message_xof(m, 'DST', 32, '128' as never, shake128), TypeError);
      throws(() => expand_message_xof(m, 'DST', 32, 128, shake128, 1 as never), TypeError);
      throws(() => expand_message_xof(m, 'DST', 32, 128, shake128, null as never), TypeError);

      const dst = new Uint8Array(256).fill(1);
      throws(() => expand_message_xof(new Uint8Array([1]), dst, 32, NaN, shake128), /k/);
      throws(() => expand_message_xof(new Uint8Array([1]), dst, 32, -1, shake128), /k/);
      eql(expand_message_xof(new Uint8Array([1]), dst, 0, 0, shake128).length, 0);

      const failCreate = Object.assign(() => new Uint8Array(), {
        create() {
          throw new Error('xof create reached');
        },
      });
      throws(
        () =>
          expand_message_xof(
            new Uint8Array([1]),
            new Uint8Array(256).fill(1),
            65536,
            128,
            failCreate as never
          ),
        RangeError
      );
    });
  });
  testCurve(nist.p256_hasher, 'P256_XMD_SHA-256_SSWU_RO_', 'P256_XMD_SHA-256_SSWU_NU_');
  testCurve(nist.p384_hasher, 'P384_XMD_SHA-384_SSWU_RO_', 'P384_XMD_SHA-384_SSWU_NU_');
  testCurve(nist.p521_hasher, 'P521_XMD_SHA-512_SSWU_RO_', 'P521_XMD_SHA-512_SSWU_NU_');
  testCurve(bls12_381.G1, 'BLS12381G1_XMD_SHA-256_SSWU_RO_', 'BLS12381G1_XMD_SHA-256_SSWU_NU_');
  testCurve(bls12_381.G2, 'BLS12381G2_XMD_SHA-256_SSWU_RO_', 'BLS12381G2_XMD_SHA-256_SSWU_NU_');
  testCurve(secp256k1_hasher, 'secp256k1_XMD_SHA-256_SSWU_RO_', 'secp256k1_XMD_SHA-256_SSWU_NU_');
  testCurve(
    ed25519_hasher,
    'edwards25519_XMD_SHA-512_ELL2_RO_',
    'edwards25519_XMD_SHA-512_ELL2_NU_'
  );
  testCurve(ed448_hasher, 'edwards448_XOF_SHAKE256_ELL2_RO_', 'edwards448_XOF_SHAKE256_ELL2_NU_');

  it('mapToCurve treats u, u + p and u - p as the same field element', () => {
    for (const hasher of [
      nist.p256_hasher,
      nist.p384_hasher,
      nist.p521_hasher,
      secp256k1_hasher,
      bls12_381.G1,
      ed25519_hasher,
      ed448_hasher,
    ]) {
      const p = hasher.Point.Fp.ORDER;
      for (const u of [0n, 1n, 2n, 12345n]) {
        const Q = hasher.mapToCurve(u);
        eql(hasher.mapToCurve(u + p).equals(Q), true);
        eql(hasher.mapToCurve(u - p).equals(Q), true);
      }
    }
    const p = bls12_381.fields.Fp.ORDER;
    const Q = bls12_381.G2.mapToCurve([1n, 2n]);
    eql(bls12_381.G2.mapToCurve([1n + p, 2n - p]).equals(Q), true);
  });

  it('hash_to_field validates count, extension degree, k, and characteristic', () => {
    const msg = new Uint8Array([1, 2, 3]);
    const opts = { DST: 'DST', p: 17n, m: 1, k: 128, expand: 'xmd' as const, hash: sha256 };
    throws(() => hash_to_field(msg, 0, opts), RangeError);
    throws(() => hash_to_field(msg, 1, { ...opts, m: 0 }), RangeError);
    for (const bad of [-1, NaN, 1.5, Infinity]) {
      throws(() => hash_to_field(msg, bad, opts), RangeError);
      throws(() => hash_to_field(msg, 1, { ...opts, m: bad }), RangeError);
      throws(() => hash_to_field(msg, 1, { ...opts, k: bad }), RangeError);
    }
    throws(() => hash_to_field(msg, '1' as never, opts), TypeError);
    throws(() => hash_to_field(msg, 1, null as never), TypeError);
    throws(() => hash_to_field(msg, 1, { ...opts, allowEmptyDST: 1 as never }), TypeError);
    throws(() => hash_to_field(msg, 1, { ...opts, allowEmptyDST: null as never }), TypeError);
    eql(hash_to_field(msg, 1, { ...opts, k: 0 })[0].length, 1);

    throws(() => hash_to_field(msg, 1, { ...opts, p: 1n }), /characteristic/);
    throws(() => hash_to_field(msg, 1, { ...opts, p: 0n }), /characteristic/);
    throws(() => hash_to_field(msg, 1, { ...opts, p: -17n }), /characteristic/);
  });
});

it('SWU, isogenyMap, and sqrt_ratio edge cases', () => {
  const Fp = Field(13n);
  throws(() => mapToCurveSimpleSWU(Fp, { A: 0n, B: 1n, Z: 6n }), /invalid/i);
  throws(() => mapToCurveSimpleSWU(Fp, { A: 1n, B: 0n, Z: 6n }), /invalid/i);
  throws(() => mapToCurveSimpleSWU(Fp, { A: 1n, B: 1n, Z: 12n }), /invalid/i);
  throws(() => mapToCurveSimpleSWU(Fp, { A: 1n, B: 1n, Z: 4n }), /invalid/i);

  const Fp5 = Field(5n);
  // RFC 9380 Appendix H.2 criterion 4: g(B / (Z * A)) must be square in F.
  throws(() => mapToCurveSimpleSWU(Fp5, { A: 2n, B: 1n, Z: 2n }), /invalid/i);

  const Fp17 = Field(17n);
  throws(() => isogenyMap(Fp17, [[], [1n], [1n], [1n]]), /isogenyMap/);

  const xDenZero = isogenyMap(Fp17, [[3n], [0n], [5n], [1n]]);
  const yDenZero = isogenyMap(Fp17, [[3n], [1n], [5n], [0n]]);
  eql(xDenZero(7n, 11n), { x: 0n, y: 0n });
  eql(yDenZero(7n, 11n), { x: 0n, y: 0n });

  const Fp13 = Field(13n);
  eql(SWUFpSqrtRatio(Fp13, 2n)(0n, 1n), { isValid: true, value: 0n });
  eql(SWUFpSqrtRatio(Fp13, 2n)(0n, 0n), { isValid: false, value: 0n });
  const Fp11 = Field(11n);
  eql(SWUFpSqrtRatio(Fp11, 2n)(0n, 1n), { isValid: true, value: 0n });
  eql(SWUFpSqrtRatio(Fp11, 2n)(0n, 0n), { isValid: false, value: 0n });

  throws(() => SWUFpSqrtRatio({ ORDER: 11n } as any, 2n), /"BYTES" expected number/);
});

it('SWU hash and encode avoid variable-time field inversion', () => {
  const curve = nist.p256.Point.CURVE();
  const field = Field(curve.p);
  let inversions = 0;
  const Fp = Object.create(field, {
    inv: {
      value(n: bigint) {
        inversions++;
        return field.inv(n);
      },
    },
    div: {
      value(a: bigint, b: bigint) {
        inversions++;
        return field.div(a, b);
      },
    },
  });
  const swu = mapToCurveSimpleSWU(Fp, { A: curve.a, B: curve.b, Z: Fp.neg(10n) });
  const hasher = createHasher(
    weierstrass(curve, { Fp }),
    ([u]) => swu(u),
    nist.p256_hasher.defaults
  );
  const msg = asciiToBytes('abc');
  inversions = 0;
  const point = hasher.hashToCurve(msg);
  const encoded = hasher.encodeToCurve(msg);
  eql(inversions, 0);
  eql(point.toHex(), nist.p256_hasher.hashToCurve(msg).toHex());
  eql(encoded.toHex(), nist.p256_hasher.encodeToCurve(msg).toHex());
});

it.runWhen(import.meta.url);
