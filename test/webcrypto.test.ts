import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual, notDeepStrictEqual, notStrictEqual, rejects, throws } from 'node:assert';
import { ed25519, x25519 } from '../src/ed25519.ts';
import { ed448, x448 } from '../src/ed448.ts';
import { p256, p384, p521 } from '../src/nist.ts';
import * as webcrypto from '../src/webcrypto.ts';

const CURVES = {
  p256: { noble: p256, web: webcrypto.p256, canSign: true, canDerive: true },
  p384: { noble: p384, web: webcrypto.p384, canSign: true, canDerive: true },
  p521: { noble: p521, web: webcrypto.p521, canSign: true, canDerive: true },
  ed25519: { noble: ed25519, web: webcrypto.ed25519, canSign: true },
  ed448: { noble: ed448, web: webcrypto.ed448, canSign: true },
  x25519: { noble: x25519, web: webcrypto.x25519, canDerive: true },
  x448: { noble: x448, web: webcrypto.x448, canDerive: true },
};

// This commented code must be kept for future reference
// function nobleJWK(curve, noble, key) {
//   if (curve === 'X25519' || curve === 'Ed25519' || curve === 'Ed448') {
//     const basic = {
//       key_ops: curve === 'X25519' ? ['deriveBits'] : ['sign'],
//       ext: true,
//       crv: curve,
//       x: base64urlnopad.encode(noble.getPublicKey(key)),
//       d: base64urlnopad.encode(key),
//       kty: 'OKP',
//     };
//     return basic;
//   }
//   const { x, y } = noble.Point.fromBytes(noble.getPublicKey(key)).toAffine();
//   const Fp = noble.Point.Fp;
//   return {
//     key_ops: ['sign', 'deriveBits'],
//     ext: true,
//     kty: 'EC',
//     crv: curve,
//     x: base64urlnopad.encode(Fp.toBytes(x)),
//     y: base64urlnopad.encode(Fp.toBytes(y)),
//     d: base64urlnopad.encode(key),
//   };
// }

const MSG = new Uint8Array([1, 2, 3]);
describe('webcrypto', () => {
  const isDeno = process?.versions?.deno;
  const isBun = process?.versions?.bun;
  for (const c in CURVES) {
    // `continue`, not `return`: a `return` would exit the whole describe callback, silently
    // skipping later supported curves (e.g. ed25519/x25519 on Deno) and the standalone tests below.
    if (['ed25519', 'x25519', 'ed448', 'x448'].includes(c) && isBun) continue;
    if (['ed448', 'x448', 'p521'].includes(c) && isDeno) continue;
    describe(c, () => {
      const { noble, web, canDerive, canSign } = CURVES[c];
      it('raw, pkcs8, spki, and jwk', async () => {
        for (const keyType of ['raw', 'pkcs8', 'spki', 'jwk']) {
          // Basic
          deepStrictEqual(await web.isSupported(), true);
          // Keygen
          const formatSec = keyType === 'spki' ? 'raw' : keyType;
          const formatPub = keyType === 'pkcs8' ? 'raw' : keyType;
          const randomWeb = await web.utils.randomSecretKey(formatSec);
          const randomNoble = noble.utils.randomSecretKey();
          const randomNobleConverted = await web.utils.convertSecretKey(
            randomNoble,
            'raw',
            formatSec
          );
          const randomNoblePub = await web.getPublicKey(randomNobleConverted, {
            formatSec: formatSec,
            formatPub: formatPub,
          });
          const publicWeb = await web.getPublicKey(randomWeb, {
            formatSec: formatSec,
            formatPub: formatPub,
          });
          const rawPrivWeb = await web.utils.convertSecretKey(randomWeb, formatSec, 'raw');
          const rawPubWeb = await web.utils.convertPublicKey(publicWeb, formatPub, 'raw');
          deepStrictEqual(rawPubWeb, noble.getPublicKey(rawPrivWeb, false));
          deepStrictEqual(
            await web.getPublicKey(randomNobleConverted, {
              formatSec: formatSec,
              formatPub: 'raw',
            }),
            noble.getPublicKey(randomNoble, false)
          );
          deepStrictEqual(
            await web.utils.convertPublicKey(randomNoblePub, formatPub, 'raw'),
            noble.getPublicKey(randomNoble, false)
          );
          // Sign
          if (canSign) {
            const sigWeb = await web.sign(MSG, randomWeb, { formatSec });
            const sigNoble = noble.sign(MSG, randomNoble);
            deepStrictEqual(await web.verify(sigWeb, MSG, publicWeb, { formatPub }), true);
            deepStrictEqual(await web.verify(sigNoble, MSG, randomNoblePub, { formatPub }), true);
            deepStrictEqual(noble.verify(sigWeb, MSG, rawPubWeb, { lowS: false }), true);
          }
          // Get shared secret
          if (canDerive && formatSec === formatPub) {
            const webShared = await web.getSharedSecret(randomWeb, randomNoblePub, {
              formatSec,
              formatPub,
            });
            const nobleShared = noble.getSharedSecret(rawPrivWeb, noble.getPublicKey(randomNoble));
            // Montgomery APIs already return raw u; Weierstrass APIs return SEC1 0x04 || x || y.
            const rawNobleShared =
              c === 'x25519' || c === 'x448' ? nobleShared : nobleShared.slice(1);
            deepStrictEqual(rawNobleShared, webShared);
          }
        }
      });
    });
  }

  it('wrapECDSA utils convert ECDH-flavored JWK secret keys', async () => {
    const secretKey = Uint8Array.from([
      1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
      27, 28, 29, 30, 31, 32,
    ]);
    const peerSecretKey = Uint8Array.from([
      32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9,
      8, 7, 6, 5, 4, 3, 2, 1,
    ]);
    const ecdhJwk = {
      ...(await webcrypto.p256.utils.convertSecretKey(secretKey, 'raw', 'jwk')),
      key_ops: ['deriveBits'],
    };
    const peerPkcs8 = await webcrypto.p256.utils.convertSecretKey(peerSecretKey, 'raw', 'pkcs8');
    const peerPublicKey = await webcrypto.p256.getPublicKey(peerPkcs8, {
      formatSec: 'pkcs8',
      formatPub: 'jwk',
    });
    const shared = await webcrypto.p256.getSharedSecret(ecdhJwk, peerPublicKey, {
      formatSec: 'jwk',
      formatPub: 'jwk',
    });
    deepStrictEqual(shared.length, 32);
    deepStrictEqual(await webcrypto.p256.utils.convertSecretKey(ecdhJwk, 'jwk', 'raw'), secretKey);
    // `use: 'enc'` (no key_ops) routes to ECDH like getPublicKey(); ECDSA import would reject it.
    const { key_ops: _ops, ...base } = ecdhJwk;
    const encJwk = { ...base, use: 'enc' };
    deepStrictEqual(await webcrypto.p256.utils.convertSecretKey(encJwk, 'jwk', 'raw'), secretKey);
    deepStrictEqual(
      await webcrypto.p256.getPublicKey(encJwk, { formatSec: 'jwk', formatPub: 'raw' }),
      await webcrypto.p256.getPublicKey(base, { formatSec: 'jwk', formatPub: 'raw' })
    );
  });

  it('getPublicKey imports JWK input and returns platform-exported public fields', async () => {
    const web = webcrypto.p256;
    const formats = { formatSec: 'jwk', formatPub: 'jwk' } as const;
    const jwk = (await web.utils.randomSecretKey('jwk')) as Record<string, unknown>;
    const result = await web.getPublicKey(
      { ...jwk, kid: 'sample', key_ops: ['deriveBits'] },
      formats
    );
    const { d, x, y, kid } = result as Record<string, unknown>;
    deepStrictEqual([d, x, y, kid], [undefined, jwk.x, jwk.y, undefined]);
    await rejects(() => web.getPublicKey(new Uint8Array(32), formats));
    await rejects(() => web.getPublicKey({ ...jwk, crv: 'P-384' }, formats));
  });

  it('derives public keys from restricted signing and ECDH JWKs', async () => {
    const web = webcrypto.p256;
    for (const [name, use, usages] of [
      ['ECDSA', 'sig', ['sign', 'verify']],
      ['ECDH', 'enc', ['deriveBits']],
    ] as const) {
      const { publicKey, privateKey } = await crypto.subtle.generateKey(
        { name, namedCurve: 'P-256' },
        true,
        [...usages]
      );
      const jwk = { ...(await crypto.subtle.exportKey('jwk', privateKey)), use, ext: false };
      for (const formatPub of ['raw', 'spki', 'jwk'] as const) {
        const actual = await web.getPublicKey(jwk, { formatSec: 'jwk', formatPub });
        const expected = await crypto.subtle.exportKey(formatPub, publicKey);
        deepStrictEqual(
          actual,
          formatPub === 'jwk' ? expected : new Uint8Array(expected as ArrayBuffer)
        );
      }
      deepStrictEqual(jwk.ext, false);
      deepStrictEqual(jwk.key_ops, [usages[0]]);
    }
  });

  it('verify throws on wrong signature length and rejects null options', async () => {
    for (const [web, sigLen] of [
      [webcrypto.p256, 64],
      [webcrypto.p384, 96],
      [webcrypto.p521, 132],
      [webcrypto.ed25519, 64],
    ] as const) {
      if (!(await web.isSupported())) continue;
      const msg = new Uint8Array(32).fill(1);
      const { secretKey, publicKey } = await web.keygen();
      const sig = await web.sign(msg, secretKey);
      deepStrictEqual(sig.length, sigLen);
      deepStrictEqual(await web.verify(sig, msg, publicKey), true);
      deepStrictEqual(await web.verify(new Uint8Array(sigLen), msg, publicKey), false);
      await rejects(() => web.verify(sig.subarray(1), msg, publicKey), RangeError);
      await rejects(() => web.verify(new Uint8Array(sigLen + 8), msg, publicKey), RangeError);
      await rejects(() => web.verify('00' as never, msg, publicKey), TypeError);
      await rejects(() => web.verify(sig, msg, publicKey, null as never), TypeError);
      await rejects(() => web.verify(sig, msg, publicKey, { formatPub: null as never }), TypeError);
      await rejects(() => web.sign(msg, secretKey, null as never), TypeError);
      await rejects(() => web.getPublicKey(secretKey, null as never), TypeError);
    }
    await rejects(
      () => webcrypto.x25519.getSharedSecret(new Uint8Array(32), new Uint8Array(32), null as never),
      TypeError
    );
  });

  it('snapshots deferred byte inputs at invocation time, including Buffers', async () => {
    const web = webcrypto.p256;
    deepStrictEqual(await web.isSupported(), true);
    const copy = (bytes: Uint8Array): Uint8Array =>
      typeof Buffer === 'undefined' ? Uint8Array.from(bytes) : Buffer.from(bytes);
    const keypair = await web.keygen();
    const stateA = new Uint8Array(32).fill(0x41);
    const stateB = new Uint8Array(32).fill(0x42);

    const message = copy(stateA);
    const pendingSign = web.sign(message, keypair.secretKey);
    message.set(stateB);
    const signature = await pendingSign;
    deepStrictEqual(await web.verify(signature, stateA, keypair.publicKey), true);
    deepStrictEqual(await web.verify(signature, stateB, keypair.publicKey), false);

    const verifyMessage = copy(stateA);
    const verifySignature = copy(await web.sign(stateA, keypair.secretKey));
    const pendingVerify = web.verify(verifySignature, verifyMessage, keypair.publicKey);
    verifyMessage.set(stateB);
    verifySignature.fill(0);
    deepStrictEqual(await pendingVerify, true);

    const alice = await web.keygen();
    const bob = await web.keygen();
    const mallory = await web.keygen();
    const peer = copy(bob.publicKey);
    const pendingSecret = web.getSharedSecret(alice.secretKey, peer);
    peer.set(mallory.publicKey);
    const shared = await pendingSecret;
    deepStrictEqual(shared, await web.getSharedSecret(alice.secretKey, bob.publicKey));
    notDeepStrictEqual(shared, await web.getSharedSecret(alice.secretKey, mallory.publicKey));
  });

  it('snapshots deferred ECDH JWK peers and format options at invocation time', async () => {
    const web = webcrypto.p256;
    deepStrictEqual(await web.isSupported(), true);
    const alice = await web.keygen();
    const bob = await web.keygen();
    const mallory = await web.keygen();
    const expected = await web.getSharedSecret(alice.secretKey, bob.publicKey);

    const bobJwk: any = await web.getPublicKey(bob.secretKey, {
      formatSec: 'pkcs8',
      formatPub: 'jwk',
    });
    const malloryJwk: any = await web.getPublicKey(mallory.secretKey, {
      formatSec: 'pkcs8',
      formatPub: 'jwk',
    });
    const pendingPeer = web.getSharedSecret(alice.secretKey, bobJwk, {
      formatSec: 'pkcs8',
      formatPub: 'jwk',
    });
    Object.assign(bobJwk, malloryJwk);
    bobJwk.key_ops.push('verify');
    deepStrictEqual(await pendingPeer, expected);

    const freshBobJwk: any = await web.getPublicKey(bob.secretKey, {
      formatSec: 'pkcs8',
      formatPub: 'jwk',
    });
    const formats: any = { formatSec: 'pkcs8', formatPub: 'jwk' };
    const pendingFormats = web.getSharedSecret(alice.secretKey, freshBobJwk, formats);
    formats.formatSec = 'raw';
    formats.formatPub = 'raw';
    deepStrictEqual(await pendingFormats, expected);
  });

  it('exported JWK key_ops is a copy of the internal usage array', async () => {
    const web = webcrypto.p256;
    deepStrictEqual(await web.isSupported(), true);
    const { secretKey, publicKey } = await web.keygen();
    const msg = Uint8Array.of(1, 2, 3);
    const sig = await web.sign(msg, secretKey);
    deepStrictEqual(await web.verify(sig, msg, publicKey), true);
    const jwk: any = await web.getPublicKey(secretKey, { formatPub: 'jwk' });
    deepStrictEqual(jwk.key_ops, ['verify']);
    // Editing key_ops of an exported JWK must not affect the wrapper or other exported JWKs
    jwk.key_ops.push('deriveBits');
    deepStrictEqual(await web.verify(sig, msg, publicKey), true);
    const jwk2: any = await web.getPublicKey(secretKey, { formatPub: 'jwk' });
    deepStrictEqual(jwk2.key_ops, ['verify']);
    notStrictEqual(jwk2.key_ops, jwk.key_ops);
  });

  it('raw private-key and local hex validation', async () => {
    await rejects(
      () => webcrypto.p256.utils.convertSecretKey(new Uint8Array(31), 'raw', 'pkcs8'),
      /"secretKey" expected Uint8Array of length 32, got length=31/
    );

    deepStrictEqual(webcrypto.__TEST.hexToBytesLocal('aBcD'), Uint8Array.from([0xab, 0xcd]));
    throws(() => webcrypto.__TEST.hexToBytesLocal('gg'));
    throws(() => webcrypto.__TEST.hexToBytesLocal('0x'));
  });
});

it.runWhen(import.meta.url);
