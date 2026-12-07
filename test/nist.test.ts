import { sha224, sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import { sha3_224, sha3_256, sha3_384, sha3_512, shake128, shake256 } from '@noble/hashes/sha3.js';
import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, throws } from 'node:assert';
import { DER } from '../src/abstract/der.ts';
import { ecdsa, weierstrass } from '../src/abstract/weierstrass.ts';
import { brainpoolP256r1, brainpoolP384r1, brainpoolP512r1 } from '../src/misc.ts';
import { p256, p384, p521 } from '../src/nist.ts';
import { secp256k1 } from '../src/secp256k1.ts';
import {
  asciiToBytes,
  bytesToHex,
  bytesToNumberBE,
  concatBytes,
  hexToBytes,
  numberToBytesBE,
} from '../src/utils.ts';
import { p192, p224, secp192r1, secp224r1 } from './_more-curves.helpers.ts';
import { deepHexToBytes, json, jsonGZ } from './utils.ts';

const PREFIX = './vectors/acvp-vectors/wycheproof/testvectors_v1/';
const deepJson = (name) => deepHexToBytes(jsonGZ(PREFIX + name + '_test.json.gz'));
// The combined multi-curve ecdh/ecdsa files only exist in Wycheproof's deleted
// legacy testvectors/ directory; the v1 per-curve split dropped FRP256v1,
// secp224k1 ECDH and the brainpool *t1 twists, so local copies are kept.
const LEGACY_PREFIX = './vectors/wycheproof/';
const deepJsonLegacy = (name) => deepHexToBytes(json(LEGACY_PREFIX + name + '_test.json'));

// TODO: maybe add to noble-hashes?
const wrapShake = (shake, dkLen) => {
  const hashC = (msg) => shake(msg, { dkLen });
  hashC.outputLen = dkLen;
  hashC.blockLen = shake.blockLen;
  hashC.create = () => shake.create({ dkLen });
  return hashC;
};
const shake128_224 = wrapShake(shake128, 224 / 8);
const shake128_256 = wrapShake(shake128, 256 / 8);
const shake256_256 = wrapShake(shake256, 256 / 8);
const shake256_384 = wrapShake(shake256, 384 / 8);
const shake256_512 = wrapShake(shake256, 512 / 8);

// prettier-ignore
const NIST = {
  secp192r1, P192: p192,
  secp224r1, P224: p224,
  secp256r1: p256, P256: p256,
  secp384r1: p384, P384: p384,
  secp521r1: p521, P521: p521,
  secp256k1,
};

const WYCHEPROOF_CURVE_PARAMS = jsonGZ(PREFIX + 'ec_prime_order_curves_test.json.gz').testGroups[0]
  .tests;
const WYCHEPROOF_CURVES = new WeakMap();
function getWycheproofCurve(name, hash = sha256) {
  let byName = WYCHEPROOF_CURVES.get(hash);
  if (!byName) WYCHEPROOF_CURVES.set(hash, (byName = new Map()));
  const cached = byName.get(name);
  if (cached) return cached;
  const v = WYCHEPROOF_CURVE_PARAMS.find((v) => v.name === name);
  if (!v) throw new Error('missing Wycheproof curve parameters: ' + name);
  const curve = ecdsa(
    weierstrass({
      p: BigInt(`0x${v.p}`),
      a: BigInt(`0x${v.a}`),
      b: BigInt(`0x${v.b}`),
      n: BigInt(`0x${v.n}`),
      h: BigInt(v.h),
      Gx: BigInt(`0x${v.gx}`),
      Gy: BigInt(`0x${v.gy}`),
    }),
    hash
  );
  byName.set(name, curve);
  return curve;
}

it('fields', () => {
  const vectors = {
    secp192r1: 0xfffffffffffffffffffffffffffffffeffffffffffffffffn,
    secp224r1: 0xffffffffffffffffffffffffffffffff000000000000000000000001n,
    secp256r1: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
    secp256k1: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn,
    secp384r1:
      0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,
    secp521r1:
      0x01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffn,
  };
  for (const n in vectors) eql(NIST[n].Point.Fp.ORDER, vectors[n]);
});

// We don't support ASN.1 encoding of points. For tests we've implemented quick
// and dirty parser: take X last bytes of ASN.1 encoded sequence.
// If that doesn't work, we ignore such vector.
function verifyECDHVector(test, curve) {
  // noble-curves accepts SEC1 points, not SubjectPublicKeyInfo. These cases only test the wrapper's
  // ASN.1/OID validation and are counted explicitly by each caller.
  if (
    test.flags.includes('InvalidAsn') ||
    test.flags.includes('UnnamedCurve') ||
    test.flags.includes('WrongCurve')
  )
    return false;
  const { public: pkW, private: skW, shared } = test;
  const pk = test.flags.includes('CompressedPoint')
    ? pkW.subarray(-curve.lengths.publicKey)
    : concatBytes(new Uint8Array([0x04]), pkW.subarray(-(curve.lengths.publicKeyUncompressed - 1)));

  // Wycheproof ECDH stores private scalars as integers, not fixed-width scalar byte strings.
  // Normalize them to the curve scalar width so omitted leading-zero padding stays an integer-format
  // fixture detail and does not exercise the P-521 65-byte parse-acceptance path.
  const sk = numberToBytesBE(bytesToNumberBE(skW), curve.Point.Fn.BYTES);
  if (test.result === 'valid' || test.result === 'acceptable') {
    const expected = numberToBytesBE(bytesToNumberBE(shared), curve.Point.Fp.BYTES);
    eql(curve.getSharedSecret(sk, pk).slice(1), expected, 'valid');
  } else if (test.result === 'invalid') {
    throws(() => curve.getSharedSecret(sk, pk));
  } else throw new Error('unknown test result');
  return true;
}

describe('wycheproof ECDH', () => {
  const vecdh = deepJsonLegacy('ecdh');
  for (const { curve: curveName } of vecdh.testGroups) {
    it(curveName, () => {
      const group = vecdh.testGroups.find((group) => group.curve === curveName);
      if (!group) throw new Error('missing ECDH vector: ' + curveName);
      const curve = getWycheproofCurve(group.curve);
      let spkiOnly = 0;
      for (const test of group.tests) {
        if (!verifyECDHVector(test, curve)) spkiOnly++;
      }
      eql(spkiOnly, 14, `${curveName}: explicit SPKI-only vectors`);
    });
  }

  // More per curve tests
  const WYCHEPROOF_ECDH = {
    p224: {
      curve: p224,
      tests: ['ecdh_secp224r1', 'ecdh_secp224r1_ecpoint'],
    },
    p256: {
      curve: p256,
      tests: ['ecdh_secp256r1', 'ecdh_secp256r1_ecpoint'],
    },
    secp256k1: {
      curve: secp256k1,
      tests: ['ecdh_secp256k1'],
    },
    p384: {
      curve: p384,
      tests: ['ecdh_secp384r1', 'ecdh_secp384r1_ecpoint'],
    },
    p521: {
      curve: p521,
      tests: ['ecdh_secp521r1', 'ecdh_secp521r1_ecpoint'],
    },

    // brainpool
    brainpoolP256r1: { curve: brainpoolP256r1, tests: ['ecdh_brainpoolP256r1'] },
    brainpoolP384r1: { curve: brainpoolP384r1, tests: ['ecdh_brainpoolP384r1'] },
    brainpoolP512r1: { curve: brainpoolP512r1, tests: ['ecdh_brainpoolP512r1'] },
  };
  const EXPECTED_SPKI_ONLY = {
    ecdh_secp224r1: 252,
    ecdh_secp224r1_ecpoint: 0,
    ecdh_secp256r1: 259,
    ecdh_secp256r1_ecpoint: 6,
    ecdh_secp256k1: 256,
    ecdh_secp384r1: 252,
    ecdh_secp384r1_ecpoint: 0,
    ecdh_secp521r1: 260,
    ecdh_secp521r1_ecpoint: 10,
    ecdh_brainpoolP256r1: 262,
    ecdh_brainpoolP384r1: 270,
    ecdh_brainpoolP512r1: 258,
  };

  for (const name in WYCHEPROOF_ECDH) {
    const { curve, tests } = WYCHEPROOF_ECDH[name];
    for (let i = 0; i < tests.length; i++) {
      const file = tests[i];
      it(`additional ${name}`, () => {
        const curveTests = deepJson(file);
        let spkiOnly = 0;
        for (let j = 0; j < curveTests.testGroups.length; j++) {
          const group = curveTests.testGroups[j];
          for (const test of group.tests) {
            if (!verifyECDHVector(test, curve)) spkiOnly++;
          }
        }
        eql(spkiOnly, EXPECTED_SPKI_ONLY[file], `${file}: explicit SPKI-only vectors`);
      });
    }
  }
});

const WYCHEPROOF_ECDSA = {
  p224: {
    curve: p224,
    hashes: {
      sha224: {
        hash: sha224,
        tests: ['ecdsa_secp224r1_sha224'],
      },
      sha256: {
        hash: sha256,
        tests: ['ecdsa_secp224r1_sha256'],
      },
      sha3_224: {
        hash: sha3_224,
        tests: ['ecdsa_secp224r1_sha3_224'],
      },
      sha3_256: {
        hash: sha3_256,
        tests: ['ecdsa_secp224r1_sha3_256'],
      },
      sha3_512: {
        hash: sha3_512,
        tests: ['ecdsa_secp224r1_sha3_512'],
      },
      sha512: {
        hash: sha512,
        tests: ['ecdsa_secp224r1_sha512'],
      },
      shake128: {
        hash: shake128_224,
        tests: ['ecdsa_secp224r1_shake128'],
      },
    },
  },
  secp256k1: {
    curve: secp256k1,
    hashes: {
      sha256: {
        hash: sha256,
        tests: ['ecdsa_secp256k1_sha256', 'ecdsa_secp256k1_sha256_bitcoin'],
      },
      sha3_256: {
        hash: sha3_256,
        tests: ['ecdsa_secp256k1_sha3_256'],
      },
      sha3_512: {
        hash: sha3_512,
        tests: ['ecdsa_secp256k1_sha3_512'],
      },
      sha512: {
        hash: sha512,
        tests: ['ecdsa_secp256k1_sha512'],
      },
      shake128: {
        hash: shake128_256,
        tests: ['ecdsa_secp256k1_shake128'],
      },
      shake256: {
        hash: shake256_256,
        tests: ['ecdsa_secp256k1_shake256'],
      },
    },
  },
  p256: {
    curve: p256,
    hashes: {
      sha256: {
        hash: sha256,
        tests: ['ecdsa_secp256r1_sha256'],
      },
      sha3_256: {
        hash: sha3_256,
        tests: ['ecdsa_secp256r1_sha3_256'],
      },
      sha3_512: {
        hash: sha3_512,
        tests: ['ecdsa_secp256r1_sha3_512'],
      },
      sha512: {
        hash: sha512,
        tests: ['ecdsa_secp256r1_sha512'],
      },
      shake128: {
        hash: shake128_256,
        tests: ['ecdsa_secp256r1_shake128'],
      },
    },
  },
  p384: {
    curve: p384,
    hashes: {
      sha256: {
        hash: sha256,
        tests: ['ecdsa_secp384r1_sha256'],
      },
      sha384: {
        hash: sha384,
        tests: ['ecdsa_secp384r1_sha384'],
      },
      sha3_384: {
        hash: sha3_384,
        tests: ['ecdsa_secp384r1_sha3_384'],
      },
      sha3_512: {
        hash: sha3_512,
        tests: ['ecdsa_secp384r1_sha3_512'],
      },
      sha512: {
        hash: sha512,
        tests: ['ecdsa_secp384r1_sha512'],
      },
      shake256: {
        hash: shake256_384,
        tests: ['ecdsa_secp384r1_shake256'],
      },
    },
  },
  p521: {
    curve: p521,
    hashes: {
      sha3_512: {
        hash: sha3_512,
        tests: ['ecdsa_secp521r1_sha3_512'],
      },
      sha512: {
        hash: sha512,
        tests: ['ecdsa_secp521r1_sha512'],
      },
      shake256: {
        hash: shake256_512,
        tests: ['ecdsa_secp521r1_shake256'],
      },
    },
  },
  brainpoolP256r1: {
    curve: brainpoolP256r1,
    hashes: {
      sha256: { hash: sha256, tests: ['ecdsa_brainpoolP256r1_sha256'] },
      sha3_256: { hash: sha3_256, tests: ['ecdsa_brainpoolP256r1_sha3_256'] },
    },
  },
  brainpoolP384r1: {
    curve: brainpoolP384r1,
    hashes: {
      sha384: { hash: sha384, tests: ['ecdsa_brainpoolP384r1_sha384'] },
      sha3_384: { hash: sha3_384, tests: ['ecdsa_brainpoolP384r1_sha3_384'] },
    },
  },
  brainpoolP512r1: {
    curve: brainpoolP512r1,
    hashes: {
      sha512: { hash: sha512, tests: ['ecdsa_brainpoolP512r1_sha512'] },
      sha3_512: { hash: sha3_512, tests: ['ecdsa_brainpoolP512r1_sha3_512'] },
    },
  },
};

function runWycheproof(name, CURVE, group, index) {
  const key = group.publicKey;
  const pubKey = CURVE.Point.fromBytes(key.uncompressed);
  eql(pubKey.x, bytesToNumberBE(key.wx));
  eql(pubKey.y, bytesToNumberBE(key.wy));
  const pubR = pubKey.toBytes();
  for (const test of group.tests) {
    const { msg: m, sig } = test;
    if (test.result === 'valid' || test.result === 'acceptable') {
      const verified = CURVE.verify(sig, m, pubR, {
        lowS: name === 'secp256k1',
        format: 'der',
      });
      if (name === 'secp256k1') {
        // lowS: true for secp256k1
        eql(
          verified,
          !CURVE.Signature.fromBytes(sig, 'der').hasHighS(),
          `${index}: verify invalid`
        );
      } else {
        eql(verified, true, `${index}: verify invalid`);
      }
    } else if (test.result === 'invalid') {
      let failed = false;
      try {
        failed = !CURVE.verify(sig, m, pubR, { lowS: name === 'secp256k1', format: 'der' });
      } catch (error) {
        failed = true;
      }
      eql(failed, true, `${index}: verify valid, must be invalid`);
    } else throw new Error('unknown test result');
  }
}

describe('wycheproof ECDSA', () => {
  it('generic', () => {
    const vecdsa = deepJsonLegacy('ecdsa');
    const hashes = {
      'SHA-224': sha224,
      'SHA-256': sha256,
      'SHA-384': sha384,
      'SHA-512': sha512,
    };
    for (const group of vecdsa.testGroups) {
      const hash = hashes[group.sha];
      if (!hash) throw new Error('unsupported Wycheproof hash: ' + group.sha);
      const CURVE = getWycheproofCurve(group.key.curve, hash);
      const hasLowS = group.key.curve === 'secp256k1';
      const pubKey = CURVE.Point.fromBytes(group.key.uncompressed);
      eql(pubKey.x, bytesToNumberBE(group.key.wx));
      eql(pubKey.y, bytesToNumberBE(group.key.wy));
      for (const test of group.tests) {
        // These old Wycheproof vectors which still accept missing zero, new one is not.
        if (test.flags.includes('MissingZero') && test.result === 'acceptable')
          test.result = 'invalid';
        const { msg: m, sig, result } = test;
        if (result === 'valid' || result === 'acceptable') {
          const verified = CURVE.verify(sig, m, pubKey.toBytes(), {
            lowS: hasLowS,
            format: 'der',
          });
          if (hasLowS) {
            // lowS: true for secp256k1
            eql(verified, !CURVE.Signature.fromBytes(sig, 'der').hasHighS(), `valid`);
          } else {
            eql(verified, true, `valid`);
          }
        } else if (result === 'invalid') {
          let failed = false;
          try {
            failed = !CURVE.verify(sig, m, pubKey.toBytes(), { lowS: hasLowS, format: 'der' });
          } catch (error) {
            failed = true;
          }
          eql(failed, true, 'invalid');
        } else throw new Error('unknown test result');
      }
    }
  });
  for (const name in WYCHEPROOF_ECDSA) {
    const { curve, hashes } = WYCHEPROOF_ECDSA[name];
    describe(name, () => {
      for (const hName in hashes) {
        const { hash, tests } = hashes[hName];
        const CURVE = ecdsa(curve.Point, hash);
        it(`${name}/${hName}`, () => {
          for (let i = 0; i < tests.length; i++) {
            const groups = deepJson(tests[i]).testGroups;
            for (let j = 0; j < groups.length; j++) {
              const group = groups[j];
              runWycheproof(name, CURVE, group, `${i}/${j}`);
            }
          }
        });
      }
    });
  }
});

const hexToBigint = (hex) => BigInt(`0x${hex}`);
describe('RFC6979', () => {
  for (const name of ['P192', 'P224', 'P256', 'P384', 'P521']) {
    it(name, () => {
      const rfc6979 = jsonGZ('./vectors/acvp-vectors/rfc/6979-deterministic-ecdsa/vectors.json.gz');
      const v = rfc6979.find((v) => v.curve === `NIST ${name[0]}-${name.slice(1)}`);
      if (!v) throw new Error('missing RFC6979 vector: ' + name);
      const curve = NIST[name];
      // Each curve signs with its default hash; the RFC lists all five hashes.
      const hash = {
        P192: 'SHA-256',
        P224: 'SHA-224',
        P256: 'SHA-256',
        P384: 'SHA-384',
        P521: 'SHA-512',
      }[name];
      eql(curve.Point.Fn.ORDER, hexToBigint(v.q));
      // RFC 6979 publishes `x` as an integer. Convert it to the curve's fixed-width scalar bytes so
      // shortened P-521 integer fixtures stay integer fixtures instead of testing 65-byte parsing.
      const priv = numberToBytesBE(hexToBigint(v.private), curve.Point.Fn.BYTES);
      const pubKey = curve.getPublicKey(priv);
      const pubPoint = curve.Point.fromBytes(pubKey);
      eql(pubPoint.x, hexToBigint(v.Ux));
      eql(pubPoint.y, hexToBigint(v.Uy));
      for (const c of v.cases.filter((c) => c.hash === hash)) {
        const h = asciiToBytes(c.message);
        const opts = { lowS: false, format: 'der' };
        const sig = curve.sign(h, priv, opts);
        const sigObj = curve.Signature.fromBytes(sig, 'der');
        eql(sigObj.r, hexToBigint(c.r), 'R');
        eql(sigObj.s, hexToBigint(c.s), 'S');
        eql(curve.verify(sigObj.toBytes('der'), h, pubKey, opts), true, 'verify(1)');
        eql(
          curve.verify(sigObj.toBytes('compact'), h, pubKey, { ...opts, format: 'compact' }),
          true,
          'verify(2)'
        );
        // default format
        eql(curve.verify(sigObj.toBytes(), h, pubKey, { lowS: false }), true, 'verify(3)');
        // overwrite to use default
        eql(
          curve.verify(sigObj.toBytes(), h, pubKey, Object.assign({}, opts, { format: undefined })),
          true,
          'verify(3)'
        );
      }
    });
  }
});

it('properly add leading zero to DER', () => {
  throws(() => DER._tlv.encode(256, ''));
  throws(() => DER._tlv.encode(1.5 as any, ''));
  throws(() => DER._tlv.encode(0x02, null as any), /string|type=object/i);
  throws(() => DER._tlv.decode(256, new Uint8Array([0x02, 0x00])), /tlv\.decode: wrong tag/);
  throws(() => DER._tlv.decode(0x03, new Uint8Array([0x02, 0x00])), /wrong tlv/);
  throws(
    () => DER._tlv.decode(0x02, { length: 2, 0: 0x02, 1: 0x00 } as any),
    /Uint8Array|DER data/i
  );
  throws(() => DER.toSig('3006020101020102' as any), /Uint8Array|signature/i);
  throws(() => DER._int.decode(new Uint8Array([])));
  throws(() => DER.toSig(new Uint8Array([0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01])));
  eql(DER.toSig(new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01])), {
    r: 0n,
    s: 1n,
  });
  // Valid DER
  eql(
    DER.toSig(
      hexToBytes(
        '303c021c70049af31f8348673d56cece2b27e587a402f2a48f0b21a7911a480a021c2840bf24f6f66be287066b7cbf38788e1b7770b18fd1aa6a26d7c6dc'
      )
    ),
    {
      r: 11796871166002955884468185727465595477481802908758874298363724580874n,
      s: 4239126896857047637966364941684493209162496401998708914961872570076n,
    }
  );
  // Invalid DER (missing trailing zero)
  throws(() =>
    DER.toSig(
      hexToBytes(
        '303c021c70049af31f8348673d56cece2b27e587a402f2a48f0b21a7911a480a021cd7bf40db0909941d78f9948340c69e14c5417f8c840b7edb35846361'
      )
    )
  );
  // Correctly adds trailing zero
  eql(
    DER.hexFromSig({
      r: 11796871166002955884468185727465595477481802908758874298363724580874n,
      s: 22720819770293592156700650145335132731295311312425682806720849797985n,
    }),
    '303d021c70049af31f8348673d56cece2b27e587a402f2a48f0b21a7911a480a021d00d7bf40db0909941d78f9948340c69e14c5417f8c840b7edb35846361'
  );
  const zero = { r: 0n, s: 0n };
  eql(DER.toSig(hexToBytes(DER.hexFromSig(zero))), zero);
});

it('bounds DER signatures before oversized INTEGER conversion', () => {
  const Fn = secp256k1.Point.Fn;
  const integer = (length: number): string => {
    const bytes = new Uint8Array(length);
    bytes[0] = 1; // canonical positive INTEGER without sign padding
    return DER._tlv.encode(0x02, bytesToHex(bytes));
  };
  const signature = (rLength: number, sLength = 1): Uint8Array =>
    hexToBytes(DER._tlv.encode(0x30, integer(rLength) + integer(sLength)));

  // The largest valid scalars need the one extra DER sign-padding byte and remain supported.
  const valid = new secp256k1.Signature(Fn.ORDER - 1n, Fn.ORDER - 1n).toBytes('der');
  eql(secp256k1.Signature.fromBytes(valid, 'der').toBytes('der'), valid);

  const oversizedInteger = signature(Fn.BYTES + 2);
  throws(() => secp256k1.Signature.fromBytes(oversizedInteger, 'der'), /integer too large/);

  const oversizedSignature = signature(2 * Fn.BYTES + 16);
  throws(() => secp256k1.Signature.fromBytes(oversizedSignature, 'der'), /DER signature too long/);

  const message = new Uint8Array([1, 2, 3]);
  const publicKey = secp256k1.Point.BASE.toBytes();
  eql(secp256k1.verify(oversizedInteger, message, publicKey, { format: 'der' }), false);
  eql(secp256k1.verify(oversizedSignature, message, publicKey, { format: 'der' }), false);
});

it('have proper GLV endomorphism logic in secp256k1', () => {
  const endoVectors = json('./vectors/secp256k1/endomorphism.json');
  const Point = secp256k1.Point;
  for (let item of endoVectors) {
    const point = Point.fromAffine({ x: BigInt(item.ax), y: BigInt(item.ay) });
    const c = point.multiplyUnsafe(BigInt(item.scalar)).toAffine();
    eql(c.x, BigInt(item.cx));
    eql(c.y, BigInt(item.cy));
  }
});

it('P256/P521 edge cases', () => {
  const a = { x: 0n, y: 0x99b7a386f1d07c29dbcc42a27b5f9449abe3d50de25178e8d7407a95e8b06c0bn };
  const b = { x: 0n, y: 0x66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4n };
  const pa = new p256.Point(a.x, a.y, 1n);
  const pb = new p256.Point(b.x, b.y, 1n);
  let isCompressed = true;
  eql(p256.Point.fromBytes(pa.toBytes(isCompressed)), pa);
  eql(p256.Point.fromBytes(pb.toBytes(isCompressed)), pb);
  isCompressed = false;
  eql(p256.Point.fromBytes(pa.toBytes(isCompressed)), pa);
  eql(p256.Point.fromBytes(pb.toBytes(isCompressed)), pb);

  // elliptic 6.6.0 edge-case
  const privKey = hexToBytes(
    '01535d22d63de9195efd4c41358ddc89c68b6cc202b558fbf48a09e95dddf953afc1b4cfed6df0f3330f986735085e367fd07030c3ab49dcd3461197b00f09a064fb'
  );
  const msg = hexToBytes('12f830e9591916ec');
  const sig =
    '308188024201e92eeaf15414d4af3ee933825131867b6cb10234f28336ac976a' +
    '99127139f23100458a9ee7184bfa64540ba385331eb3b469f491b3da013c42ad' +
    '154a5907f554f0024200db3703c6d51b8a85c10c21b7643fe751781a7ad5708e' +
    '3a944107f6da086afdc8532765871a9cabc81cec0f5b28ee59f0c72b48b72a39' +
    'ae2d230dfb03afb9968a94';

  const hexp = p521.sign(msg, privKey, { lowS: false, format: 'der' });
  eql(bytesToHex(hexp), sig, 'P521 DER signature');

  const Fn = p521.Point.Fn;
  const canonical = Fn.toBytes(1n);
  eql(canonical.length, 66);
  eql(Fn.fromBytes(canonical), 1n);
  throws(() => Fn.fromBytes(canonical.subarray(1)));
});

it.runWhen(import.meta.url);
