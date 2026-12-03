import { sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, throws } from 'node:assert';
import { eddsa } from '../src/abstract/edwards.ts';
import { ed25519, ed25519ctx, ed25519ph, ristretto255, x25519 } from '../src/ed25519.ts';
import { ed448, ed448ph, x448 } from '../src/ed448.ts';
import { numberToBytesLE } from '../src/utils.ts';
import { deepHexToBytes, jsonGZ } from './utils.ts';

const VECTORS_RFC8032 = deepHexToBytes([
  {
    fn: ed25519ctx,
    secretKey: '0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6',
    publicKey: 'dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292',
    message: 'f726936d19c800494e3fdaff20b276a8',
    context: '666f6f',
    signature:
      '55a4cc2f70a54e04288c5f4cd1e45a7b' +
      'b520b36292911876cada7323198dd87a' +
      '8b36950b95130022907a7fb7c4e9b2d5' +
      'f6cca685a587b4b21f4b888e4e7edb0d',
  },
  {
    fn: ed25519ctx,
    secretKey: '0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6',
    publicKey: 'dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292',
    message: 'f726936d19c800494e3fdaff20b276a8',
    context: '626172',
    signature:
      'fc60d5872fc46b3aa69f8b5b4351d580' +
      '8f92bcc044606db097abab6dbcb1aee3' +
      '216c48e8b3b66431b5b186d1d28f8ee1' +
      '5a5ca2df6668346291c2043d4eb3e90d',
  },
  {
    fn: ed25519ctx,
    secretKey: '0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6',
    publicKey: 'dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292',
    message: '508e9e6882b979fea900f62adceaca35',
    context: '666f6f',
    signature:
      '8b70c1cc8310e1de20ac53ce28ae6e72' +
      '07f33c3295e03bb5c0732a1d20dc6490' +
      '8922a8b052cf99b7c4fe107a5abb5b2c' +
      '4085ae75890d02df26269d8945f84b0b',
  },
  {
    fn: ed25519ctx,
    secretKey: 'ab9c2853ce297ddab85c993b3ae14bcad39b2c682beabc27d6d4eb20711d6560',
    publicKey: '0f1d1274943b91415889152e893d80e93275a1fc0b65fd71b4b0dda10ad7d772',
    message: 'f726936d19c800494e3fdaff20b276a8',
    context: '666f6f',
    signature:
      '21655b5f1aa965996b3f97b3c849eafb' +
      'a922a0a62992f73b3d1b73106a84ad85' +
      'e9b86a7b6005ea868337ff2d20a7f5fb' +
      'd4cd10b0be49a68da2b2e0dc0ad8960f',
  },
  {
    fn: ed25519ph,
    secretKey: '833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42',
    publicKey: 'ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf',
    message: '616263',
    signature:
      '98a70222f0b8121aa9d30f813d683f80' +
      '9e462b469c7ff87639499bb94e6dae41' +
      '31f85042463c2a355a2003d062adf5aa' +
      'a10b8c61e636062aaad11c2a26083406',
  },
]);

describe('RFC8032', () => {
  it('vectors', () => {
    for (let i = 0; i < VECTORS_RFC8032.length; i++) {
      const v = VECTORS_RFC8032[i];
      const { context } = v;
      eql(v.fn.getPublicKey(v.secretKey), v.publicKey, `${i}: public key`);
      eql(v.fn.sign(v.message, v.secretKey, { context }), v.signature, `${i}: sign`);
      eql(v.fn.verify(v.signature, v.message, v.publicKey, { context }), true, `${i}: verify`);
    }
  });
  it('sign reads the context once', () => {
    const { message, secretKey, context, signature } = VECTORS_RFC8032[0];
    let reads = 0;
    const options = {
      get context() {
        reads++;
        return context;
      },
    };
    eql(ed25519ctx.sign(message, secretKey, options), signature);
    eql(reads, 1);
  });
  it('signature options must be own properties', () => {
    const { message, secretKey, publicKey, context, signature } = VECTORS_RFC8032[0];
    throws(() => ed25519ctx.sign(message, secretKey, Object.create({ context })), TypeError);
    throws(
      () => ed25519ctx.verify(signature, message, publicKey, Object.create({ context })),
      TypeError
    );
    const options = Object.assign(Object.create({ zip215: true }), { context });
    throws(() => ed25519ctx.verify(signature, message, publicKey, options), TypeError);
  });
  it('Ed25519ctx requires a context and Ed25519ph accepts the empty context', () => {
    const { message, secretKey, publicKey, signature } = VECTORS_RFC8032[0];
    for (const options of [{}, { context: new Uint8Array() }]) {
      throws(() => ed25519ctx.sign(message, secretKey, options), RangeError);
      throws(
        () => ed25519ctx.verify(signature, message, publicKey, options),
        /context must not be empty/
      );
    }
    const phSig = ed25519ph.sign(message, secretKey);
    eql(ed25519ph.verify(phSig, message, publicKey, { context: new Uint8Array() }), true);
  });
  it('sign snapshots Buffer messages before nonce and challenge hashing', () => {
    if (typeof Buffer === 'undefined') return;
    const stateA = Buffer.alloc(32, 0x41);
    const stateB = Buffer.alloc(32, 0x42);
    const message = Buffer.from(stateA);
    let calls = 0;
    const racingHash = (data: Uint8Array) => {
      calls++;
      // Hash order is secret expansion, nonce, challenge. Mutate after the nonce input was built.
      if (calls === 2) message.set(stateB);
      return sha512(data);
    };
    Object.assign(racingHash, { outputLen: sha512.outputLen, blockLen: sha512.blockLen });
    const adjustScalarBytes = (bytes: Uint8Array) => {
      bytes[0] &= 248;
      bytes[31] &= 127;
      bytes[31] |= 64;
      return bytes;
    };
    const isolated = eddsa(ed25519.Point, racingHash as typeof sha512, {
      adjustScalarBytes,
      zip215: true,
    });
    const secretKey = ed25519.utils.randomSecretKey();
    const publicKey = ed25519.getPublicKey(secretKey);
    const signature = isolated.sign(message, secretKey);
    eql(ed25519.verify(signature, stateA, publicKey), true, 'bound to invocation-time state');
    eql(ed25519.verify(signature, stateB, publicKey), false, 'not bound to mutated state');
  });
});

it('EdDSA verify throws on misuse and returns false on undecodable inputs', () => {
  const msg = Uint8Array.of(1, 2, 3);
  const ctx = { context: Uint8Array.of(7) };
  const cases = [
    [ed25519, {}],
    [ed25519ctx, ctx],
    [ed25519ph, {}],
    [ed448, {}],
    [ed448, ctx],
    [ed448ph, ctx],
  ] as const;
  for (const [C, opts] of cases) {
    const sk = C.utils.randomSecretKey();
    const pk = C.getPublicKey(sk);
    const sig = C.sign(msg, sk, opts);
    const { signature: sigLen, publicKey: pkLen } = C.lengths;
    eql(C.verify(sig, msg, pk, opts), true);
    // Misuse: null / non-object options, null or wrong-type option values, wrong types and lengths.
    throws(() => C.sign(msg, sk, null as any), TypeError);
    throws(() => C.verify(sig, msg, pk, null as any), TypeError);
    throws(() => C.verify(sig, msg, pk, 'x' as any), TypeError);
    for (const bad of [null, 1, 'true']) {
      throws(() => C.verify(sig, msg, pk, { ...opts, zip215: bad as any }), TypeError);
      throws(() => C.utils.isValidPublicKey(pk, bad as any), TypeError);
      throws(() => C.Point.fromBytes(pk, bad as any), TypeError);
      throws(() => C.Point.BASE.precompute(4, bad as any), TypeError);
    }
    throws(() => C.sign(msg, sk, { context: null as any }), TypeError);
    throws(() => C.verify(sig, msg, pk, { context: null as any }), TypeError);
    throws(() => C.verify(sig, msg, pk, { context: 'x' as any }), TypeError);
    throws(() => C.verify(sig.subarray(1), msg, pk, opts), RangeError);
    throws(() => C.verify(sig, msg, pk.subarray(1), opts), RangeError);
    throws(() => C.verify(sig, 'msg' as any, pk, opts), TypeError);
    if (C !== ed25519) {
      throws(() => C.verify(sig, msg, pk, { context: new Uint8Array(256) }), RangeError);
    }
    // Context misuse throws even when the signature does not decode.
    const badSig = new Uint8Array(sigLen).fill(0xff);
    throws(() => C.verify(badSig, msg, pk, { context: 'x' as any }), TypeError);
    if (C !== ed25519)
      throws(() => C.verify(badSig, msg, pk, { context: new Uint8Array(256) }), RangeError);
    // Correctly sized but undecodable signatures / keys are just invalid.
    eql(C.verify(new Uint8Array(sigLen).fill(0xff), msg, pk, opts), false);
    eql(C.verify(sig, msg, new Uint8Array(pkLen).fill(0xff), opts), false);
    eql(C.utils.isValidPublicKey(new Uint8Array(pkLen + 1)), false);
  }
  // Deliberate exception: Ed25519ctx without a context is misuse, even inside verify().
  const sk = ed25519ctx.utils.randomSecretKey();
  const pk = ed25519ctx.getPublicKey(sk);
  const sig = ed25519ctx.sign(msg, sk, ctx);
  throws(() => ed25519ctx.verify(sig, msg, pk), RangeError);
  // ...also when the signature is undecodable or the public key is small-order (identity).
  throws(() => ed25519ctx.verify(new Uint8Array(64).fill(0xff), msg, pk), RangeError);
  const identity = Uint8Array.of(1, ...new Uint8Array(31));
  throws(() => ed25519ctx.verify(sig, msg, identity), RangeError);
  throws(() => ed25519ctx.verify(sig, msg, identity, { context: new Uint8Array() }), RangeError);
  eql(ed25519ctx.verify(sig, msg, identity, ctx), false);
});

it('Edwards invalid points throw RangeError', () => {
  throws(() => ed25519.Point.ZERO.assertValidity(), RangeError);
  throws(() => ed448.Point.ZERO.assertValidity(), RangeError);
  throws(() => ristretto255.Point.ZERO.assertValidity(), RangeError);
  // y = 2 is not on edwards25519.
  throws(() => ed25519.Point.fromBytes(Uint8Array.of(2, ...new Uint8Array(31))), RangeError);
});

it('Edwards projective coordinates must be field elements', () => {
  for (const { Point } of [ed25519, ed448]) {
    const { X, Y, T } = Point.BASE;
    throws(() => new Point(X, Y, Point.Fp.ORDER, T), /coordinate/);
  }
});

// x25519
describe('X25519 RFC7748 ECDH', () => {
  const rfc7748Mul = deepHexToBytes([
    {
      scalar: 'a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4',
      u: 'e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c',
      outputU: 'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552',
    },
    {
      scalar: '4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d',
      u: 'e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493',
      outputU: '95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957',
    },
  ]);
  it('scalarMult vectors', () => {
    for (let i = 0; i < rfc7748Mul.length; i++) {
      const v = rfc7748Mul[i];
      eql(x25519.scalarMult(v.scalar, v.u), v.outputU, i.toString());
    }
  });

  const rfc7748Iter = [
    { scalar: '422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079', iters: 1 },
    { scalar: '684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51', iters: 1000 },
  ];
  it('scalarMult iterations', () => {
    for (let i = 0; i < rfc7748Iter.length; i++) {
      const { scalar, iters } = rfc7748Iter[i];
      let k = x25519.GuBytes;
      for (let i = 0, u = k; i < iters; i++) [k, u] = [x25519.scalarMult(k, u), k];
      eql(bytesToHex(k), scalar, `x${iters}`);
    }
  });

  it('getSharedKey', () => {
    const { alicePrivate, alicePublic, bobPrivate, bobPublic, shared } = deepHexToBytes({
      alicePrivate: '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a',
      alicePublic: '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
      bobPrivate: '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb',
      bobPublic: 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f',
      shared: '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742',
    });
    eql(alicePublic, x25519.getPublicKey(alicePrivate));
    eql(bobPublic, x25519.getPublicKey(bobPrivate));
    eql(x25519.scalarMult(alicePrivate, bobPublic), shared);
    eql(x25519.scalarMult(bobPrivate, alicePublic), shared);
  });

  it('X25519/getSharedSecret() should be commutative', () => {
    for (let i = 0; i < 512; i++) {
      const asec = x25519.utils.randomSecretKey();
      const apub = x25519.getPublicKey(asec);
      const bsec = x25519.utils.randomSecretKey();
      const bpub = x25519.getPublicKey(bsec);
      try {
        eql(x25519.getSharedSecret(asec, bpub), x25519.getSharedSecret(bsec, apub));
      } catch (error) {
        console.error('not commutative', { asec, apub, bsec, bpub });
        throw error;
      }
    }
  });

  describe('toMontgomery()', () => {
    it('ed25519 toMontgomery outputs, keyPair, and ECDH', () => {
      const edSecret = hexToBytes(
        '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'
      );
      const edPublic = ed25519.getPublicKey(edSecret);
      const xPrivate = ed25519.utils.toMontgomerySecret(edSecret);
      eql(bytesToHex(xPrivate), 'a8cd44eb8e93319c0570bc11005c0e0189d34ff02f6c17773411ad191293c94f');
      const xPublic = ed25519.utils.toMontgomery(edPublic);
      eql(bytesToHex(xPublic), 'ed7749b4d989f6957f3bfde6c56767e988e21c9f8784d91d610011cd553f9b06');

      const randomEdSecret = ed25519.utils.randomSecretKey();
      const randomEdPublic = ed25519.getPublicKey(randomEdSecret);
      const xSecret = ed25519.utils.toMontgomerySecret(randomEdSecret);
      const expectedXPublic = x25519.getPublicKey(xSecret);
      eql(ed25519.utils.toMontgomery(randomEdPublic), expectedXPublic);

      const edSecret1 = ed25519.utils.randomSecretKey();
      const edPublic1 = ed25519.getPublicKey(edSecret1);
      const edSecret2 = ed25519.utils.randomSecretKey();
      const edPublic2 = ed25519.getPublicKey(edSecret2);
      eql(
        x25519.getSharedSecret(
          ed25519.utils.toMontgomerySecret(edSecret1),
          ed25519.utils.toMontgomery(edPublic2)
        ),
        x25519.getSharedSecret(
          ed25519.utils.toMontgomerySecret(edSecret2),
          ed25519.utils.toMontgomery(edPublic1)
        )
      );
    });

    it('ed448 toMontgomery outputs, keyPair, and ECDH', () => {
      const edSecret = hexToBytes(
        '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab1'
      );
      const edPublic = ed448.getPublicKey(edSecret);
      const xPrivate = ed448.utils.toMontgomerySecret(edSecret);
      eql(
        bytesToHex(xPrivate),
        'b891484436bde1596114f68f5911a7c1c08908c4150724e7a4b9efe5c9dc7ed97a19a10319f2ac14bed4087c688d66b51d3f4f281bd362a9'
      );
      const xPublic = ed448.utils.toMontgomery(edPublic);
      eql(
        bytesToHex(xPublic),
        '8b596ceacda13c99a4c968f6feac6c101f4eb1e7d6c45192f029ee7725e3a10bc64b123322e0f7b4e9edeaa70e05e297311171ee73f550a0'
      );

      const randomEdSecret = ed448.utils.randomSecretKey();
      const randomEdPublic = ed448.getPublicKey(randomEdSecret);
      const xSecret = ed448.utils.toMontgomerySecret(randomEdSecret);
      const expectedXPublic = x448.getPublicKey(xSecret);
      eql(ed448.utils.toMontgomery(randomEdPublic), expectedXPublic);

      const edSecret1 = ed448.utils.randomSecretKey();
      const edPublic1 = ed448.getPublicKey(edSecret1);
      const edSecret2 = ed448.utils.randomSecretKey();
      const edPublic2 = ed448.getPublicKey(edSecret2);
      eql(
        x448.getSharedSecret(
          ed448.utils.toMontgomerySecret(edSecret1),
          ed448.utils.toMontgomery(edPublic2)
        ),
        x448.getSharedSecret(
          ed448.utils.toMontgomerySecret(edSecret2),
          ed448.utils.toMontgomery(edPublic1)
        )
      );
    });
  });

  it('base point', () => {
    const { y } = ed25519ph.Point.BASE;
    const { Fp } = ed25519ph.Point;
    const u = Fp.create((y + 1n) * Fp.inv(1n - y));
    eql(numberToBytesLE(u, 32), x25519.GuBytes);
  });

  it('wycheproof', () => {
    const x25519vectors = jsonGZ(
      './vectors/acvp-vectors/wycheproof/testvectors_v1/x25519_test.json.gz'
    );
    const group = deepHexToBytes(x25519vectors.testGroups[0]);
    let strictRejects = 0;
    group.tests.forEach((v, i) => {
      const comment = `(${i}, ${v.result}) ${v.comment}`;
      if (v.result === 'valid' || v.result === 'acceptable') {
        try {
          const shared = x25519.scalarMult(v.private, v.public);
          eql(shared, v.shared, comment);
        } catch (e) {
          if (e.message.includes('invalid private or public key received')) {
            strictRejects++;
            return;
          }
          throw e;
        }
      } else if (v.result === 'invalid') {
        let failed = false;
        try {
          x25519.scalarMult(v.private, v.public);
        } catch (error) {
          failed = true;
        }
        eql(failed, true, comment);
      } else throw new Error('unknown test result');
    });
    eql(strictRejects, 31, 'explicit stricter-than-Wycheproof rejections');
  });
});

it.runWhen(import.meta.url);
