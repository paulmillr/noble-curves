import { sha512 } from '@noble/hashes/sha2.js';
import {
  hexToBytes as bytes,
  concatBytes,
  bytesToHex as hex,
  randomBytes,
} from '@noble/hashes/utils.js';
import { describe, it } from '@paulmillr/jsbt/test.js';
import * as fc from '@paulmillr/jsbt/random.js';
import { deepStrictEqual as eql, strictEqual, throws } from 'node:assert';
import { ed25519 as ed, ED25519_TORSION_SUBGROUP, numberToBytesLE } from './ed25519.helpers.ts';
import { expectVerifyFalse, getTypeTestsNonUi8a, json, jsonGZ, txt } from './utils.ts';

// Any changes to the file will need to be aware of the fact
// the file is shared between noble-curves and noble-ed25519.

describe('ed25519', () => {
  const Point = ed.Point;
  const isNobleCurves = !!Point.Fp;
  const CURVE_N = ed.Point.CURVE().n;

  function bytes32(numOrStr) {
    let hex2 = typeof numOrStr === 'string' ? numOrStr : numOrStr.toString(16);
    return bytes(hex2.padStart(64, '0'));
  }

  if (isNobleCurves) Point.BASE.precompute(6, false);

  describe('getPublicKey()', () => {
    it('reject invalid inputs', () => {
      const invalidPriv = new Uint8Array(33).fill(1);
      throws(() => ed.getPublicKey(invalidPriv), '>32byte private key');
      for (const item of getTypeTestsNonUi8a()) {
        // @ts-ignore
        throws(() => ed.getPublicKey(item));
      }
    });
  });

  describe('sign()', () => {
    it('random signature and static vectors', () => {
      const priv = ed.utils.randomSecretKey();
      const pub = ed.getPublicKey(priv);
      const msg = new TextEncoder().encode('hello');
      const sig = ed.sign(msg, priv);
      eql(ed.verify(sig, msg, pub), true, 'creates random signature');

      // https://ed25519.cr.yp.to/python/sign.py
      // https://ed25519.cr.yp.to/python/sign.input
      const vectorsCrYpTo = txt('vectors/ed25519/vectors.txt');
      for (let i = 0; i < vectorsCrYpTo.length; i++) {
        const vector = vectorsCrYpTo[i];
        // Extract.
        const priv = vector[0].slice(0, 64);
        const expectedPub = vector[1];
        const msg = vector[2];
        const expectedSignature = vector[3].slice(0, 128);

        // Calculate
        const pub = ed.getPublicKey(bytes32(priv));
        eql(hex(pub), expectedPub);
        eql(pub, Point.fromBytes(pub).toBytes());

        const signature = hex(ed.sign(bytes(msg), bytes(priv)));
        eql(signature, expectedSignature);
      }

      // https://tools.ietf.org/html/rfc8032#section-7
      const VECTORS_rfc8032_ed25519 = jsonGZ(
        './vectors/acvp-vectors/rfc/8032-eddsa/ed25519.json.gz'
      );
      for (const vec of VECTORS_rfc8032_ed25519) {
        const { secretKey, message, publicKey, signature } = vec;
        const pubG = ed.getPublicKey(bytes(secretKey));
        const sigG = ed.sign(bytes(message), bytes(secretKey));
        eql(hex(pubG), publicKey);
        eql(hex(sigG), signature);
      }
    });
  });

  describe('verify()', () => {
    it('static, random, mutation, and ZIP-215 cases', async () => {
      const priv = bytes32('a665a45920422f9d417e4867ef');
      const priv2 = bytes32('a675a45920422f9d417e4867ef');
      const msg = bytes('874f9960c5d2b7a9b5fad383e1ba44719ebb743a');
      const msg2 = bytes('589d8c7f1da0a24bc07b7381ad48b1cfc211af1c');

      const pub = ed.getPublicKey(priv);
      const sig = ed.sign(msg, priv);

      eql(ed.verify(sig, msg, pub), true);

      const pub2 = ed.getPublicKey(priv2);
      const sig2 = ed.sign(msg, priv);
      eql(ed.verify(sig2, msg, pub2), false);

      eql(ed.verify(sig, msg2, pub), false);

      throws(() => ed.verify(sig, msg, pub, null as never), /expected valid options object/);

      function hexa() {
        const items = '0123456789abcdef';
        return fc.integer({ min: 0, max: 15 }).map((n) => items[n]);
      }
      function hexaString(constraints = {}) {
        return fc.string({ ...constraints, unit: hexa() });
      }

      fc.assert(
        fc.property(
          hexaString({ minLength: 2, maxLength: 32 }),
          // @ts-ignore
          fc.bigInt(2n, CURVE_N),
          (msgh, privnum) => {
            const priv = bytes32(privnum);
            const pub = ed.getPublicKey(priv);
            if (msgh.length % 2 !== 0) msgh = '0' + msgh;
            const msg = bytes(msgh);
            const sig = ed.sign(msg, priv);
            eql(pub.length, 32);
            eql(sig.length, 64);
            eql(ed.verify(sig, msg, pub), true);
          }
        ),
        { numRuns: 1000 }
      );
      fc.assert(
        fc.property(
          fc.array(fc.integer({ min: 0x00, max: 0xff })),
          // @ts-ignore
          fc.array(fc.integer({ min: 0x00, max: 0xff })),
          fc.bigInt(1n, CURVE_N),
          (bytes, wrongBytes, privateKey) => {
            const privKey = bytes32(privateKey);
            const message = new Uint8Array(bytes);
            const wrongMessage = new Uint8Array(wrongBytes);
            const publicKey = ed.getPublicKey(privKey);
            const signature = ed.sign(message, privKey);
            eql(
              ed.verify(signature, wrongMessage, publicKey),
              bytes.toString() === wrongBytes.toString()
            );
          }
        ),
        { numRuns: 50 }
      );

      const privateKey = ed.utils.randomSecretKey();
      const publicKey = ed.getPublicKey(privateKey);

      for (let i = 0; i < 100; i++) {
        let pay = randomBytes(100); // payload
        let sig = ed.sign(pay, privateKey);
        if (!ed.verify(sig, pay, publicKey)) throw new Error('Signature verification failed');
        if (typeof Buffer === 'undefined') {
          if (!ed.verify(sig.slice(), pay.slice(), publicKey))
            throw new Error('Signature verification failed');
        } else {
          const signatureCopy = Buffer.alloc(sig.byteLength);
          signatureCopy.set(sig, 0); // <-- breaks
          pay = pay.slice();
          sig = sig.slice();

          if (!ed.verify(signatureCopy, pay, publicKey))
            throw new Error('Copied signature verification failed');
        }
      }

      const message = new Uint8Array([12, 12, 12]);
      const signature = ed.sign(message, bytes32(1n));
      const publicKey2 = ed.getPublicKey(bytes32(1n)); // <- was 1n
      eql(ed.verify(signature, message, publicKey2), true, 'not mutate inputs 2');

      const privateKey3 = ed.utils.randomSecretKey();
      const message3 = Uint8Array.from([0xab, 0xbc, 0xcd, 0xde]);
      const publicKey3 = ed.getPublicKey(privateKey3);
      const signature3 = ed.sign(message3, privateKey3);

      const R = signature3.slice(0, 32);
      let s_0 = signature3.slice(32, 64);
      let s_1 = hex(s_0.slice().reverse());
      let s_2 = BigInt('0x' + s_1);
      s_2 = s_2 + CURVE_N;
      let s_3 = numberToBytesLE(s_2, 32);

      const sig_invalid = concatBytes(R, s_3);
      eql(ed.verify(sig_invalid, message3, publicKey3), false, 'sig.s >= CURVE.n');

      // https://eprint.iacr.org/2020/1244
      const edgeCases = json('./vectors/ed25519/edge-cases.json');
      const list = [0, 1, 6, 7, 8, 9, 10, 11].map((i) => edgeCases[i]);
      for (let v of list) {
        const result = ed.verify(bytes(v.signature), bytes(v.message), bytes(v.pub_key), {
          zip215: false,
        });
        strictEqual(result, false, `zip215: false must not validate: ${v.signature}`);
      }

      const modN = (a: bigint, b: bigint = N) => {
        const r = a % b;
        return r >= 0n ? r : b + r;
      };
      const { secretKey, publicKey: zeroPublicKey } = ed.keygen();
      const extK = ed.utils.getExtendedPublicKey(secretKey);
      const aaaaa = extK.scalar; // private scalar
      const identityR = new Uint8Array(32);
      identityR[0] = 1; // LE encoding of y=1
      const emptyHash = sha512(new Uint8Array());
      const N = Point.CURVE().n;
      const k0 = modN(BigInt('0x' + hex(emptyHash.slice().reverse()))); // modL_LE
      const S_ = modN(k0 * aaaaa); // Step 5: Compute S = k0 * a mod N
      const S = bytes(S_.toString(16).padStart(64, '0')).reverse();
      const forgedSig = concatBytes(identityR, S); // Encode S as 32-byte little-endian
      const msgs = ['a', 'b', 'c'].map((s) => new TextEncoder().encode(s));
      msgs.push(Uint8Array.of());
      for (let msg of msgs) {
        eql(ed.verify(forgedSig, msg, zeroPublicKey), false);
        eql(ed.verify(forgedSig, msg, zeroPublicKey, { zip215: false }), false);
      }

      const zip215 = json('./vectors/ed25519/zip215.json');
      const vector = zip215.find((v) => v.valid_zip215 && !v.valid_legacy)!;
      const zipMsg = new TextEncoder().encode('Zcash');
      const zipPublicKey = bytes(vector.vk_bytes);
      const zipSignature = bytes(vector.sig_bytes);
      eql(
        {
          omitted: ed.verify(zipSignature, zipMsg, zipPublicKey),
          empty: ed.verify(zipSignature, zipMsg, zipPublicKey, {}),
          undef: ed.verify(zipSignature, zipMsg, zipPublicKey, { zip215: undefined }),
          strict: ed.verify(zipSignature, zipMsg, zipPublicKey, { zip215: false }),
        },
        { omitted: true, empty: true, undef: true, strict: false },
        'ZIP-215 default options'
      );

      strictEqual(typeof ed.utils.isValidPublicKey, 'function', 'isValidPublicKey helper exists');
      const unreduced = numberToBytesLE(ed.Point.CURVE().p + 1n, 32);
      eql(
        {
          omitted: ed.utils.isValidPublicKey(unreduced),
          undef: ed.utils.isValidPublicKey(unreduced, undefined),
          zip215: ed.utils.isValidPublicKey(unreduced, true),
          strict: ed.utils.isValidPublicKey(unreduced, false),
        },
        { omitted: true, undef: true, zip215: true, strict: false }
      );
      strictEqual(typeof ed.utils.isValidSecretKey, 'function', 'isValidSecretKey helper exists');
      const seed = new Uint8Array(ed.Point.Fp.BYTES);
      eql(ed.utils.isValidSecretKey(seed), true, 'isValidSecretKey helper width');
      const publicKey4 = bytes('17ffad8068dc0de9935d36636f3ad1b5de6de3413b12388e453b05f2a4c1d3db');
      const msg4 = bytes('090807');
      const signature4 = bytes(
        'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7fc07b8c4dcad0ae1a8df5426b3b0578753de96488dbbee400082251e372919f04'
      );
      eql(
        ed.verify(signature4, msg4, publicKey4, { zip215: true }),
        true,
        'noncanonical R original bytes'
      );
    });
  });

  describe('Point', () => {
    it('constructor, validation, multiply, torsion, and affine edge cases', () => {
      throws(() => ed.Point.BASE.subtract({ negate: () => ed.Point.ZERO } as any));

      const t = 81718630521762619991978402609047527194981150691135404693881672112315521837062n;
      throws(() => Point.fromAffine({ x: t, y: t }), /coordinate/);
      const reduced = Point.Fp.create(t);
      const malformedPoint = Point.fromAffine({ x: reduced, y: reduced });
      throws(() => malformedPoint.assertValidity());
      throws(() => new ed.Point(0n, 0n, 0n, 0n));
      throws(() => new ed.Point(1n, 1n, 0n, 1n));

      const zeros = ed.Point.fromAffine({ x: 0n, y: 0n });
      eql(zeros.equals(ed.Point.BASE.multiply(3n)), false);

      const key = ed.utils.randomSecretKey();
      const A = ed.Point.fromBytes(ed.getPublicKey(key));
      const T = ed.Point.fromBytes(bytes(ED25519_TORSION_SUBGROUP[2]));
      const B = A.add(T).add(A);
      const C = ed.Point.fromBytes(ed.getPublicKey(ed.utils.randomSecretKey()));
      eql(B.equals(C), false);

      const sig =
        '86d8373bf0797b5fee241605760ffebeae65d2d3395cd9afbf67b52f0198484344d9709abd414b2880485fa93a1bb98fb9af0f083c8c3b8141d71b9dfd448b0b';
      const msg = '48656c6c6f2c20576f726c6421';
      const pub = '34fe104df0a1348ef60699b3659b5a31b14a6f8488e14bfa55d2cc310959ae50';

      eql(ed.verify(bytes(sig), bytes(msg), bytes(pub)), false);

      throws(() => ed.Point.ZERO.multiplyUnsafe(-1n), /out of range|expected 0 <= sc < curve.n/);
      throws(
        () => ed.Point.ZERO.multiplyUnsafe(CURVE_N),
        /out of range|expected 0 <= sc < curve.n/
      );

      const curve = ed.Point.CURVE() as { p: bigint };
      const orig = curve.p;
      let changed = false;
      let after = orig;
      try {
        try {
          curve.p = 123n;
        } catch {}
        after = ed.Point.CURVE().p;
        changed = after !== orig;
      } finally {
        if (changed) curve.p = orig;
      }
      eql(after, orig);

      // https://xmr.llcoins.net/addresstests.html
      const xmrVectors = [
        [
          '090af56259a4b6bfbc4337980d5d75fbe3c074630368ff3804d33028e5dbfa77',
          '0f3b913371411b27e646b537e888f685bf929ea7aab93c950ed84433f064480d',
        ],
        [
          '00364e8711a60780382a5d57b061c126f039940f28a9e91fe039d4d3094d8b88',
          'ad545340b58610f0cd62f17d55af1ab11ecde9c084d5476865ddb4dbda015349',
        ],
        [
          '0b9bf90ff3abec042752cac3a07a62f0c16cfb9d32a3fc2305d676ec2d86e941',
          'e097c4415fe85724d522b2e449e8fd78dd40d20097bdc9ae36fe8ec6fe12cb8c',
        ],
        [
          '069d896f02d79524c9878e080308180e2859d07f9f54454e0800e8db0847a46e',
          'f12cb7c43b59971395926f278ce7c2eaded9444fbce62ca717564cb508a0db1d',
        ],
      ];
      for (const [scalarHex, pointHex] of xmrVectors) {
        const scalar = BigInt('0x' + scalarHex);
        eql(hex(Point.BASE.multiply(scalar).toBytes()), pointHex);
      }
      for (const num of [0n, 0, -1n, -1, 1.1]) {
        // @ts-ignore
        throws(() => Point.BASE.multiply(num));
      }

      const { point } = ed.utils.getExtendedPublicKey(ed.utils.randomSecretKey());
      for (const hex of ED25519_TORSION_SUBGROUP.slice(1)) {
        const dirty = point.add(Point.fromBytes(bytes(hex)));
        const cleared = dirty.clearCofactor();
        strictEqual(point.isTorsionFree(), true, `orig must be torsionFree: ${hex}`);
        strictEqual(dirty.isTorsionFree(), false, `dirty must not be torsionFree: ${hex}`);
        strictEqual(cleared.isTorsionFree(), true, `cleared must be torsionFree: ${hex}`);
        strictEqual(dirty.multiply(5n).equals(dirty.multiplyUnsafe(5n)), true);
      }

      const xy = { x: 0n, y: 1n };
      const p = Point.fromAffine(xy);
      eql(p, Point.ZERO);
      eql(p.toAffine(), xy);
    });

    it('small-order and torsioned points multiply exactly (naive reference)', () => {
      const P = ed.Point.CURVE().p;
      const Z = Point.ZERO;
      const naiveMul = (p, s) => {
        let acc = Z;
        let base = p;
        while (s > 0n) {
          if (s & 1n) acc = acc.add(base);
          if (s > 1n) base = base.double();
          s >>= 1n;
        }
        return acc;
      };
      // order-2 torsion point (0, -1)
      const T2 = Point.fromAffine({ x: 0n, y: P - 1n });
      strictEqual(T2.double().is0(), true, '(0,-1) has order 2');
      strictEqual(T2.multiply(2n).is0(), true, 'T2*2 = O');
      strictEqual(T2.multiply(3n).equals(T2), true, 'T2*3 = T2');
      strictEqual(T2.multiplyUnsafe(8n).is0(), true, 'T2*8 = O');
      // torsioned point Q+T2: multiply must be exact scalar multiplication, not "mod L
      // in the subgroup" (exercises the unblinded non-BASE constant-time path)
      const Q = Point.BASE.multiply(12345n);
      const P2 = Q.add(T2);
      for (const s of [1n, 2n, 7n, CURVE_N - 1n, (CURVE_N - 1n) / 2n]) {
        const want = naiveMul(P2, s);
        strictEqual(P2.multiply(s).equals(want), true, `torsioned multiply ${s.toString(16)}`);
        strictEqual(P2.multiplyUnsafe(s).equals(want), true, `torsioned multiplyUnsafe`);
      }
      strictEqual(Q.isTorsionFree(), true);
      strictEqual(P2.isTorsionFree(), false);
      // BASE path has blinding active (L*BASE == O): must match the naive reference
      const s = 0xdeadbeefcafen;
      strictEqual(Point.BASE.multiply(s).equals(naiveMul(Point.BASE, s)), true);
    });
  });

  // https://zips.z.cash/zip-0215
  // Vectors from https://gist.github.com/hdevalence/93ed42d17ecab8e42138b213812c8cc7
  describe('ZIP215', () => {
    it('compliance tests and scalar-boundary rejection', () => {
      const zip215 = json('./vectors/ed25519/zip215.json');
      const str = new TextEncoder().encode('Zcash');
      for (let v of zip215) {
        let noble = false;
        try {
          noble = ed.verify(bytes(v.sig_bytes), str, bytes(v.vk_bytes));
        } catch (e) {
          noble = false;
        }
        eql(noble, v.valid_zip215, JSON.stringify(v));
      }

      // sig.R = BASE, sig.s = N+1
      const sig = bytes(
        '5866666666666666666666666666666666666666666666666666666666666666eed3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010'
      );
      const msg1 = bytes('deadbeef');
      const msg2 = bytes('be'.repeat(64));
      throws(() => {
        eql(ed.verify(sig, msg1, Point.BASE), false);
      });
      eql(ed.verify(sig, msg2, Point.BASE.toBytes()), false);
    });
  });

  it('wycheproof/ED25519 (OLD)', () => {
    // Old vectors allow to test sign() because they include private key.
    const ed25519vectors_OLD = json('./vectors/ed25519/ed25519_test_OLD.json');
    for (let g = 0; g < ed25519vectors_OLD.testGroups.length; g++) {
      const group = ed25519vectors_OLD.testGroups[g];
      const key = group.key;
      eql(hex(ed.getPublicKey(bytes(key.sk))), key.pk, `(${g}, public)`);
      for (let i = 0; i < group.tests.length; i++) {
        const v = group.tests[i];
        const comment = `(${g}/${i}, ${v.result}): ${v.comment}`;
        if (v.result === 'valid' || v.result === 'acceptable') {
          eql(hex(ed.sign(bytes(v.msg), bytes(key.sk))), v.sig, comment);
          eql(ed.verify(bytes(v.sig), bytes(v.msg), bytes(key.pk)), true, comment);
        } else if (v.result === 'invalid') {
          expectVerifyFalse(
            () => ed.verify(bytes(v.sig), bytes(v.msg), bytes(key.pk)),
            /^"signature" expected Uint8Array of length \d+, got length=/,
            comment
          );
        } else throw new Error('unknown test result');
      }
    }
  });

  it('wycheproof/ED25519', () => {
    const ed25519vectors = jsonGZ(
      './vectors/acvp-vectors/wycheproof/testvectors_v1/ed25519_test.json.gz'
    );
    for (let g = 0; g < ed25519vectors.testGroups.length; g++) {
      const group = ed25519vectors.testGroups[g];
      const key = group.publicKey;
      for (let i = 0; i < group.tests.length; i++) {
        const v = group.tests[i];
        const comment = `(${g}/${i}, ${v.result}): ${v.comment}`;
        // Wycheproof targets strict RFC 8032 verification; tcId 151 (x=0 with
        // sign bit set) is correctly accepted under the default ZIP-215 rules,
        // which are covered separately by the zip215.json vectors.
        const opts = { zip215: false };
        if (v.result === 'valid' || v.result === 'acceptable') {
          eql(ed.verify(bytes(v.sig), bytes(v.msg), bytes(key.pk), opts), true, comment);
        } else if (v.result === 'invalid') {
          expectVerifyFalse(
            () => ed.verify(bytes(v.sig), bytes(v.msg), bytes(key.pk), opts),
            /^"signature" expected Uint8Array of length \d+, got length=/,
            comment
          );
        } else throw new Error('unknown test result');
      }
    }
  });
});

it.runWhen(import.meta.url);
