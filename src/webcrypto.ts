/**
 * Friendly wrapper over elliptic curves from built-in WebCrypto. Experimental: API may change.

# WebCrypto issues

## Public-key derivation

- Export of raw secret key is prohibited by spec:
  - https://w3c.github.io/webcrypto/#ecdsa-operations-export-key
    -> "If format is "raw":" -> "If the [[type]] internal slot of key is not "public",
       then throw an InvalidAccessError."
- Import of raw secret keys is prohibited by spec:
  - https://w3c.github.io/webcrypto/#ecdsa-operations-import-key
    -> "If format is "raw":" -> "If usages contains a value which is not "verify"
       then throw a SyntaxError."
- SPKI (Simple public-key infrastructure) is public-key-only
- PKCS8 is secret-key-only
- For private JWK inputs, use the provider's getPublicKey when available. Older providers can
  export an extractable private key as JWK. For a non-extractable JWK, derive the public bytes
  with the corresponding noble curve after native private-key validation.
- Noble supports generating keys for both sign, verify & getSharedSecret,
  but JWK key includes usage, which forces us to patch it (non-JWK is ok)
- We have import/export for 'raw', but it doesn't work in Firefox / Safari

## Point encoding

- Raw export of public points returns uncompressed points,
  but this is implementation specific and not much we can do there.
- `getSharedSecret` differs for p256, p384, p521:
  Noble returns 33-byte output (y-parity + x coordinate),
  while in WebCrypto returns 32-byte output (x coordinate).
  This is intentional: noble keeps the full encoded shared point, and x-only
  callers can slice it down themselves.
- `getSharedSecret` identical for X25519, X448

## Availability

Node.js additionally supports ed448.
There seems no reasonable way to check for availability, other than actually calling methods.

 * @module
 */
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */
import { _getOwnOption, abytes, copyBytes, isBytes, validateObject } from './utils.ts';

/** Raw type */
const TYPE_RAW = 'raw';
const TYPE_JWK = 'jwk';
const TYPE_SPKI = 'spki';
const TYPE_PKCS = 'pkcs8';
/** Key serialization formats supported by the WebCrypto wrappers. */
export type WebCryptoFormat =
  typeof TYPE_RAW | typeof TYPE_JWK | typeof TYPE_SPKI | typeof TYPE_PKCS;
/** WebCrypto keys can be in raw, jwk, pkcs8/spki formats. Raw is internal and fragile. */
export type WebCryptoOpts = {
  /** Preferred secret-key serialization format. */
  formatSec?: WebCryptoFormat;
  /** Preferred public-key serialization format. */
  formatPub?: WebCryptoFormat;
};
// default formats
const dfsec = TYPE_PKCS;
const dfpub = TYPE_SPKI;

function getSubtle(): any {
  const s: any = globalThis?.crypto?.subtle;
  if (typeof s === 'object' && s != null) return s;
  throw new Error('crypto.subtle must be defined');
}

function createKeygenA(
  randomSecretKey: any,
  getPublicKey: any
): (
  seed?: Uint8Array
) => Promise<{ secretKey: Uint8Array<ArrayBuffer>; publicKey: Uint8Array<ArrayBuffer> }> {
  // Runtime accepts an accidental `keygen(seed)` argument for parity with other wrappers, but the
  // seed is intentionally ignored because WebCrypto keygen here always goes through fresh keygen.
  return async function keygenA(_seed?: Uint8Array) {
    const secretKey = (await randomSecretKey()) as Uint8Array<ArrayBuffer>;
    return { secretKey, publicKey: (await getPublicKey(secretKey)) as Uint8Array<ArrayBuffer> };
  };
}

// Internal helper only: strict hex parser for the local hardcoded PKCS8 header constants.
function hexToBytesLocal(hex: string): Uint8Array<ArrayBuffer> {
  const pairs = hex.match(/[0-9a-f]{2}/gi);
  if (!pairs || pairs.length * 2 !== hex.length) throw new Error('invalid hex');
  return Uint8Array.from(pairs, (b) => Number.parseInt(b, 16));
}

export const __TEST: { hexToBytesLocal: typeof hexToBytesLocal } = /* @__PURE__ */ Object.freeze({
  hexToBytesLocal,
});

// Trying to do generics here creates hell on conversion and usage
type JsonWebKey = {
  crv?: string;
  d?: string;
  kty?: string;
  x?: string;
  y?: string;
  [key: string]: unknown;
};
type Key = JsonWebKey | Uint8Array;

function copyJwk(key: JsonWebKey): JsonWebKey {
  const copy = { ...key };
  // Standard JWKs only nest `key_ops`, but copy every top-level array so extensions cannot retain
  // a writable alias across an async boundary either.
  for (const [name, value] of Object.entries(copy)) {
    if (Array.isArray(value)) copy[name] = value.slice();
  }
  return copy;
}

type CryptoKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>;
type KeyUsage = 'deriveBits' | 'deriveKey' | 'sign' | 'verify';
type NistCurve = 'P-256' | 'P-384' | 'P-521';
type Algo = 'Ed25519' | 'Ed448' | 'X25519' | 'X448' | { name: string; namedCurve: NistCurve };
type SigAlgo = string | { name: string; hash?: { name: string } };

type KeyUtils = {
  import(key: Key, format?: WebCryptoFormat): Promise<CryptoKey>;
  export(key: CryptoKey, format?: WebCryptoFormat): Promise<JsonWebKey | Uint8Array<ArrayBuffer>>;
  convert(
    key: Key,
    inFormat?: WebCryptoFormat,
    outFormat?: WebCryptoFormat
  ): Promise<JsonWebKey | Uint8Array<ArrayBuffer>>;
};

function decodeJwkScalar(value: string, keyLen: number): Uint8Array {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(base64.padEnd(Math.ceil(base64.length / 4) * 4, '='));
  // Bun can omit leading zeroes for P-521.
  if (binary.length > keyLen) throw new RangeError('JWK scalar is too long');
  const raw = new Uint8Array(keyLen);
  const offset = keyLen - binary.length;
  for (let i = 0; i < binary.length; i++) raw[offset + i] = binary.charCodeAt(i);
  return raw;
}

// Older providers lack getPublicKey(). For a non-extractable JWK, derive the public bytes
// from its supplied scalar after WebCrypto validates the private key.
async function publicFromScalar(algo: Algo, d: string, keyLen: number): Promise<Uint8Array> {
  const secret = decodeJwkScalar(d, keyLen);
  try {
    if (typeof algo !== 'string') {
      const { p256, p384, p521 } = await import('./nist.ts');
      const curves = { 'P-256': p256, 'P-384': p384, 'P-521': p521 };
      return curves[algo.namedCurve].getPublicKey(secret, false);
    }
    if (algo === 'Ed25519' || algo === 'X25519') {
      const { ed25519, x25519 } = await import('./ed25519.ts');
      return (algo === 'Ed25519' ? ed25519 : x25519).getPublicKey(secret);
    }
    const { ed448, x448 } = await import('./ed448.ts');
    return (algo === 'Ed448' ? ed448 : x448).getPublicKey(secret);
  } finally {
    secret.fill(0);
  }
}

function assertType(type: 'private' | 'public', key: any) {
  // Callers are expected to pass a non-null key-like object; `null` / `undefined` still fail first
  // via property access before reaching the explicit wrapper error.
  if (key.type !== type) throw new Error(`invalid key type, expected ${type}`);
}

function createKeyUtils(
  algo: Algo,
  derive: boolean,
  keyLen: number,
  pkcs8header: string,
  getEcdhPublicKey?: WebCryptoBaseCurve['getPublicKey']
) {
  const secUsage: KeyUsage[] = derive ? ['deriveBits'] : ['sign'];
  const crv = typeof algo === 'string' ? algo : algo.namedCurve;
  // WebCrypto must reject a JWK whose `crv` differs from the import curve, but Deno (2.x) skips
  // that check for EC keys and would import e.g. a `crv: 'P-384'` JWK as P-256. Enforce it here.
  const checkJwk = (key: Key, format: WebCryptoFormat): void => {
    if (format !== TYPE_JWK || !key || typeof key !== 'object' || isBytes(key)) return;
    const keyCrv = _getOwnOption(key as JsonWebKey, 'crv');
    if (keyCrv !== undefined && keyCrv !== crv)
      throw new Error(`invalid JWK: crv ${String(keyCrv)} does not match ${crv}`);
  };
  const pubUsage: KeyUsage[] = derive ? [] : ['verify'];
  // Return Uint8Array instead of ArrayBuffer
  const arrBufToU8 = (res: Key, format: WebCryptoFormat): JsonWebKey | Uint8Array<ArrayBuffer> =>
    format === TYPE_JWK ? (res as JsonWebKey) : new Uint8Array(res as unknown as ArrayBuffer);
  const pub: KeyUtils = {
    async import(key: Key, format: WebCryptoFormat): Promise<CryptoKey> {
      // For sign/verify wrappers we pass caller-provided JWK metadata through unchanged and let
      // WebCrypto enforce mismatched `key_ops` / extractability instead of normalizing it here.
      checkJwk(key, format);
      const keyi: CryptoKey = await getSubtle().importKey(format, key, algo, true, pubUsage);
      assertType('public', keyi);
      return keyi;
    },
    async export(
      key: CryptoKey,
      format: WebCryptoFormat
    ): Promise<JsonWebKey | Uint8Array<ArrayBuffer>> {
      assertType('public', key);
      const keyi = await getSubtle().exportKey(format, key);
      return arrBufToU8(keyi, format);
    },
    async convert(
      key: Key,
      inFormat: WebCryptoFormat,
      outFormat: WebCryptoFormat
    ): Promise<JsonWebKey | Uint8Array<ArrayBuffer>> {
      return pub.export(await pub.import(key, inFormat), outFormat);
    },
  };
  const priv: KeyUtils = {
    async import(key: Key, format: WebCryptoFormat): Promise<CryptoKey> {
      const crypto = getSubtle();
      let keyi: CryptoKey;
      if (format === TYPE_RAW) {
        // Chrome, node, bun, deno: works
        // Safari, Firefox: Data provided to an operation does not meet requirements
        // This is the best one can do. JWK can't be used: it contains public key component inside.
        const k = abytes(key as Uint8Array, keyLen, 'secretKey');
        const head = hexToBytesLocal(pkcs8header);
        const all = new Uint8Array(head.length + k.length);
        all.set(head, 0);
        all.set(k, head.length);

        keyi = await crypto.importKey(TYPE_PKCS, all, algo, true, secUsage);
      } else {
        // Sign/verify wrappers keep caller JWK metadata as-is and assume the supplied `key_ops`
        // already match the requested operation. ECDH is different: noble treats the same key
        // material as usable for both sign and derive, so JWK imported through the derive path
        // must rewrite `key_ops` or WebCrypto refuses otherwise-correct keys exported by keygen.
        if (derive && format === TYPE_JWK) key = { ...key, key_ops: secUsage };
        checkJwk(key, format);
        keyi = await crypto.importKey(format, key, algo, true, secUsage);
      }
      assertType('private', keyi);
      return keyi;
    },
    async export(
      key: CryptoKey,
      format: WebCryptoFormat
    ): Promise<JsonWebKey | Uint8Array<ArrayBuffer>> {
      const crypto = getSubtle();
      assertType('private', key);
      if (format === TYPE_RAW) {
        // scure-base base64urlnopad could have been used, but we can't add more deps.
        // pkcs8 would be even more fragile
        const jwk = await crypto.exportKey(TYPE_JWK, key);
        return decodeJwkScalar(jwk.d, keyLen) as JsonWebKey | Uint8Array<ArrayBuffer>;
      }
      const keyi = await crypto.exportKey(format, key);
      return arrBufToU8(keyi, format);
    },
    async convert(
      key: Key,
      inFormat: WebCryptoFormat,
      outFormat: WebCryptoFormat
    ): Promise<JsonWebKey | Uint8Array<ArrayBuffer>> {
      return priv.export(await priv.import(key, inFormat), outFormat);
    },
  };
  async function getPublicKey(
    secretKey: Key,
    opts: WebCryptoOpts = {}
  ): Promise<JsonWebKey | Uint8Array<ArrayBuffer>> {
    validateObject(opts, {}, { formatSec: 'string', formatPub: 'string' }, 'opts');
    const fsec = _getOwnOption(opts, 'formatSec') ?? dfsec;
    const fpub = _getOwnOption(opts, 'formatPub') ?? dfpub;
    let jwk: JsonWebKey;
    if (fsec === TYPE_JWK) {
      const key = { ...secretKey } as JsonWebKey;
      validateObject(key, { d: 'string' }, {}, 'secretKey');
      if (_getOwnOption(key, 'use') === 'enc' && getEcdhPublicKey)
        return getEcdhPublicKey(key, { formatSec: fsec, formatPub: fpub });
      key.key_ops = secUsage;
      const subtle = getSubtle();
      const nativeDerive = typeof subtle.getPublicKey === 'function';
      const extractable = !nativeDerive && _getOwnOption(key, 'ext') !== false;
      checkJwk(key, TYPE_JWK);
      const privateKey = await subtle.importKey(TYPE_JWK, key, algo, extractable, secUsage);
      assertType('private', privateKey);
      if (nativeDerive) {
        try {
          return pub.export(await subtle.getPublicKey(privateKey, pubUsage), fpub);
        } catch (error) {
          if ((error as Error)?.name !== 'NotSupportedError') throw error;
        }
      }
      if (!extractable)
        return pub.convert(await publicFromScalar(algo, key.d!, keyLen), TYPE_RAW, fpub);
      jwk = await subtle.exportKey(TYPE_JWK, privateKey);
    } else jwk = (await priv.convert(secretKey, fsec, TYPE_JWK)) as JsonWebKey;
    delete jwk.d;
    jwk.key_ops = pubUsage.slice();
    if (fpub === TYPE_JWK) return jwk;
    return pub.convert(jwk, TYPE_JWK, fpub);
  }
  async function randomSecretKey(
    format: WebCryptoFormat = dfsec
  ): Promise<JsonWebKey | Uint8Array<ArrayBuffer>> {
    const keyPair = await getSubtle().generateKey(algo, true, secUsage);
    return priv.export(keyPair.privateKey, format);
  }
  // Key generation could be slow, so we cache result once.
  let supported: boolean | undefined;
  return {
    pub: pub as KeyUtils,
    priv: priv as KeyUtils,
    async isSupported(): Promise<boolean> {
      if (supported !== undefined) return supported;
      try {
        const crypto = getSubtle();
        const key = await crypto.generateKey(algo, true, secUsage);
        // Deno is broken and generates key for unsupported curves, but then fails on export
        await priv.export(key.privateKey, TYPE_JWK);
        // Bun fails on derive for x25519, but not x448
        if (derive) {
          await crypto.deriveBits(
            { name: typeof algo === 'string' ? algo : algo.name, public: key.publicKey },
            key.privateKey,
            8
          );
        }
        return (supported = true);
      } catch (e) {
        return (supported = false);
      }
    },
    getPublicKey,
    keygen: createKeygenA(randomSecretKey, getPublicKey),
    utils: Object.freeze({
      randomSecretKey,
      // Runtime expects both formats explicitly here; omitted formats just flow into
      // `subtle.importKey(...)`, and JWK conversion also assumes extractable keys (`ext !== false`).
      convertPublicKey: pub.convert as KeyUtils['convert'],
      // Runtime expects both formats explicitly here; omitted formats just flow into
      // `subtle.importKey(...)`, and JWK conversion also assumes extractable keys (`ext !== false`).
      convertSecretKey: priv.convert as KeyUtils['convert'],
    }),
  };
}

function createSigner(
  keys: ReturnType<typeof createKeyUtils>,
  algo: SigAlgo,
  sigLen: number
): WebCryptoSigner {
  return {
    // Historical param name: wrappers pass message bytes here, while WebCrypto performs the
    // algorithm-specific hashing itself for ECDSA. We also return provider signatures verbatim:
    // this wrapper is intentionally "raw WebCrypto", so it does not parse scalars or normalize
    // high-S ECDSA outputs into software noble's low-S convention.
    async sign(
      msgHash: Uint8Array,
      secretKey: Key,
      opts: WebCryptoOpts = {}
    ): Promise<Uint8Array<ArrayBuffer>> {
      validateObject(opts, {}, { formatSec: 'string', formatPub: 'string' }, 'opts');
      // Snapshot before the first await so a writable alias cannot replace the message.
      const message = copyBytes(abytes(msgHash, undefined, 'message'));
      const key = await keys.priv.import(secretKey, _getOwnOption(opts, 'formatSec') ?? dfsec);
      const sig = await getSubtle().sign(algo, key, message);
      return new Uint8Array(sig);
    },
    async verify(
      signature: Uint8Array,
      msgHash: Uint8Array,
      publicKey: Key,
      opts: WebCryptoOpts = {}
    ): Promise<boolean> {
      validateObject(opts, {}, { formatSec: 'string', formatPub: 'string' }, 'opts');
      // Snapshot both deferred byte inputs before awaiting key import.
      // A wrong-length signature is misuse: WebCrypto would just report it as invalid.
      const signatureBytes = copyBytes(abytes(signature, sigLen, 'signature'));
      const message = copyBytes(abytes(msgHash, undefined, 'message'));
      const key = await keys.pub.import(publicKey, _getOwnOption(opts, 'formatPub') ?? dfpub);
      return await getSubtle().verify(algo, key, signatureBytes, message);
    },
  };
}

function createECDH(
  keys: ReturnType<typeof createKeyUtils>,
  algo: Algo,
  keyLen: number
): WebCryptoECDH {
  return {
    // Runtime accepts the alternate key formats supported by `keys.import(...)`; the public type is
    // still narrower than that accepted surface.
    async getSharedSecret(
      secretKeyA: Uint8Array,
      publicKeyB: Uint8Array,
      opts: WebCryptoOpts = {}
    ): Promise<Uint8Array<ArrayBuffer>> {
      validateObject(opts, {}, { formatSec: 'string', formatPub: 'string' }, 'opts');
      // Snapshot every deferred input before importing the local key: that import awaits before the
      // peer and public-key format are consumed.
      const formatSec = _getOwnOption(opts, 'formatSec') ?? dfsec;
      const formatPub = _getOwnOption(opts, 'formatPub') ?? dfpub;
      const peer: Key = isBytes(publicKeyB)
        ? copyBytes(abytes(publicKeyB, undefined, 'publicKey'))
        : copyJwk(publicKeyB as JsonWebKey);
      const secKey = await keys.priv.import(secretKeyA, formatSec);
      const pubKey = await keys.pub.import(peer, formatPub);
      const shared = await getSubtle().deriveBits(
        { name: typeof algo === 'string' ? algo : algo.name, public: pubKey },
        secKey,
        8 * keyLen
      );
      return new Uint8Array(shared);
    },
  };
}

type WebCryptoBaseCurve = {
  name: string;
  isSupported(): Promise<boolean>;
  keygen(): Promise<{ secretKey: Uint8Array<ArrayBuffer>; publicKey: Uint8Array<ArrayBuffer> }>;
  getPublicKey(secretKey: Key, opts?: WebCryptoOpts): Promise<JsonWebKey | Uint8Array<ArrayBuffer>>;
  utils: {
    randomSecretKey: (format?: WebCryptoFormat) => Promise<JsonWebKey | Uint8Array<ArrayBuffer>>;
    convertSecretKey: (
      key: Key,
      inFormat?: WebCryptoFormat,
      outFormat?: WebCryptoFormat
    ) => Promise<JsonWebKey | Uint8Array<ArrayBuffer>>;
    convertPublicKey: (
      key: Key,
      inFormat?: WebCryptoFormat,
      outFormat?: WebCryptoFormat
    ) => Promise<JsonWebKey | Uint8Array<ArrayBuffer>>;
  };
};

// Specific per-curve methods - no reason to export them; we can't "add" a new curve
/** WebCrypto signing interface shared by ECDSA and EdDSA helpers. */
export type WebCryptoSigner = {
  /**
   * Sign one message with a WebCrypto-backed private key.
   * @param message - Message bytes to sign.
   * @param secretKey - Secret key in one supported format.
   * @param opts - Optional key-format overrides. See {@link WebCryptoOpts}.
   * @returns Signature bytes.
   */
  sign(message: Uint8Array, secretKey: Key, opts?: WebCryptoOpts): Promise<Uint8Array<ArrayBuffer>>;
  /**
   * Verify one signature with a WebCrypto-backed public key.
   * @param signature - Signature bytes.
   * @param message - Signed message bytes.
   * @param publicKey - Public key in one supported format.
   * @param opts - Optional key-format overrides. See {@link WebCryptoOpts}.
   * @returns `true` when the signature is valid.
   * @throws On wrong argument types or options. {@link TypeError}
   * @throws On wrong signature length. {@link RangeError}
   */
  verify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Key,
    opts?: WebCryptoOpts
  ): Promise<boolean>;
};
/** WebCrypto ECDH interface for shared-secret derivation. */
export type WebCryptoECDH = {
  /**
   * Derive one shared secret from a local secret key and peer public key.
   * Short-Weierstrass wrappers return the raw x-coordinate here, not noble's parity-prefixed
   * shared-point encoding. Runtime also accepts alternate key formats through `opts`, even though
   * this public type is still narrowed to byte arrays.
   * @param secA - Local secret key in one supported format.
   * @param pubB - Peer public key in one supported format.
   * @param opts - Optional key-format overrides. See {@link WebCryptoOpts}.
   * @returns Shared secret bytes.
   */
  getSharedSecret(
    secA: Uint8Array,
    pubB: Uint8Array,
    opts?: WebCryptoOpts
  ): Promise<Uint8Array<ArrayBuffer>>;
};
/** WebCrypto ECDSA interface with keygen, signing, and ECDH helpers. */
export type WebCryptoECDSA = WebCryptoBaseCurve & WebCryptoSigner & WebCryptoECDH;
/** WebCrypto EdDSA interface with keygen and signing helpers. */
export type WebCryptoEdDSA = WebCryptoBaseCurve & WebCryptoSigner;
/** WebCrypto Montgomery interface with keygen and ECDH helpers. */
export type WebCryptoMontgomery = WebCryptoBaseCurve & WebCryptoECDH;

function wrapECDSA(
  curve: NistCurve,
  hash: string,
  keyLen: number,
  pkcs8header: string
): WebCryptoECDSA {
  const ECDH_ALGO = { name: 'ECDH', namedCurve: curve };
  const keysEcdh = createKeyUtils(ECDH_ALGO, true, keyLen, pkcs8header);
  const keys = createKeyUtils(
    { name: 'ECDSA', namedCurve: curve },
    false,
    keyLen,
    pkcs8header,
    keysEcdh.getPublicKey
  );
  return Object.freeze({
    name: curve,
    // Support probing comes from the sign-side wrapper only; ECDH availability is not checked
    // independently here even though the public wrapper also exposes `getSharedSecret(...)`.
    isSupported: keys.isSupported,
    getPublicKey: keys.getPublicKey,
    keygen: createKeygenA(keys.utils.randomSecretKey, keys.getPublicKey),
    ...createSigner(keys, { name: 'ECDSA', hash: { name: hash } }, 2 * keyLen),
    ...createECDH(keysEcdh, ECDH_ALGO, keyLen),
    utils: Object.freeze({
      ...keys.utils,
      async convertSecretKey(
        key: Key,
        inFormat?: WebCryptoFormat,
        outFormat?: WebCryptoFormat
      ): Promise<JsonWebKey | Uint8Array<ArrayBuffer>> {
        const jwk = inFormat === TYPE_JWK ? (key as JsonWebKey) : undefined;
        const isObj = jwk && typeof jwk === 'object';
        const keyOps = isObj ? _getOwnOption(jwk, 'key_ops') : undefined;
        // `wrapECDSA(...)` exposes the same key material for both sign and derive, so an ECDH-flavored
        // JWK secret key from `getSharedSecret(...)` should still round-trip through `utils`.
        // Route `use: 'enc'` JWKs to ECDH too, as getPublicKey() does: ECDSA import rejects them.
        if (
          (Array.isArray(keyOps) && keyOps.length === 1 && keyOps[0] === 'deriveBits') ||
          (isObj && _getOwnOption(jwk, 'use') === 'enc')
        )
          return keysEcdh.utils.convertSecretKey(key, inFormat, outFormat);
        return keys.utils.convertSecretKey(key, inFormat, outFormat);
      },
    }),
  });
}

function wrapEdDSA(
  curve: 'Ed25519' | 'Ed448',
  keyLen: number,
  pkcs8header: string
): WebCryptoEdDSA {
  const keys = createKeyUtils(curve, false, keyLen, pkcs8header);
  return Object.freeze({
    name: curve,
    isSupported: keys.isSupported,
    // This wrapper intentionally re-exports the generic WebCrypto key-conversion/signing behavior
    // without adding extra JWK-metadata or extractability guardrails of its own.
    getPublicKey: keys.getPublicKey,
    keygen: createKeygenA(keys.utils.randomSecretKey, keys.getPublicKey),
    ...createSigner(keys, { name: curve }, 2 * keyLen),
    utils: keys.utils,
  });
}

function wrapMontgomery(
  curve: 'X25519' | 'X448',
  keyLen: number,
  pkcs8header: string
): WebCryptoMontgomery {
  const keys = createKeyUtils(curve, true, keyLen, pkcs8header);
  return Object.freeze({
    name: curve,
    isSupported: keys.isSupported,
    // This wrapper intentionally re-exports the generic ECDH key-format behavior without widening
    // the narrow public `Uint8Array` key types.
    getPublicKey: keys.getPublicKey,
    keygen: createKeygenA(keys.utils.randomSecretKey, keys.getPublicKey),
    ...createECDH(keys, curve, keyLen),
    utils: keys.utils,
  });
}

/**
 * Friendly wrapper over built-in WebCrypto NIST P-256 (secp256r1).
 * Inherits the generic WebCrypto ECDSA caveats: `isSupported()` only probes the sign-side API, and
 * the conversion/signing helpers keep the shared `createKeyUtils(...)` / `createSigner(...)` quirks,
 * including raw WebCrypto ECDSA signatures without low-S normalization.
 * @example
 * Check support, then sign and verify once with WebCrypto P-256.
 *
 * ```ts
 * if (await p256.isSupported()) {
 *   const { secretKey, publicKey } = await p256.keygen();
 *   const msg = new TextEncoder().encode('hello noble');
 *   const sig = await p256.sign(msg, secretKey);
 *   const isValid = await p256.verify(sig, msg, publicKey);
 * }
 * ```
 */
export const p256: WebCryptoECDSA = /* @__PURE__ */ wrapECDSA(
  'P-256',
  'SHA-256',
  32,
  '3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420'
);

/**
 * Friendly wrapper over built-in WebCrypto NIST P-384 (secp384r1).
 * Inherits the generic WebCrypto ECDSA caveats around support probing and key/signing conversion.
 * @example
 * Check support, then sign and verify once with WebCrypto P-384.
 *
 * ```ts
 * if (await p384.isSupported()) {
 *   const { secretKey, publicKey } = await p384.keygen();
 *   const msg = new TextEncoder().encode('hello noble');
 *   const sig = await p384.sign(msg, secretKey);
 *   const isValid = await p384.verify(sig, msg, publicKey);
 * }
 * ```
 */
export const p384: WebCryptoECDSA = /* @__PURE__ */ wrapECDSA(
  'P-384',
  'SHA-384',
  48,
  '304e020100301006072a8648ce3d020106052b81040022043730350201010430'
);

/**
 * Friendly wrapper over built-in WebCrypto NIST P-521 (secp521r1).
 * Inherits the generic WebCrypto ECDSA caveats around support probing and key/signing conversion.
 * @example
 * Check support, then sign and verify once with WebCrypto P-521.
 *
 * ```ts
 * if (await p521.isSupported()) {
 *   const { secretKey, publicKey } = await p521.keygen();
 *   const msg = new TextEncoder().encode('hello noble');
 *   const sig = await p521.sign(msg, secretKey);
 *   const isValid = await p521.verify(sig, msg, publicKey);
 * }
 * ```
 */
export const p521: WebCryptoECDSA = /* @__PURE__ */ wrapECDSA(
  'P-521',
  'SHA-512',
  66,
  '3060020100301006072a8648ce3d020106052b81040023044930470201010442'
);

/**
 * Friendly wrapper over built-in WebCrypto ed25519.
 * Inherits the generic WebCrypto EdDSA caveats around JWK conversion metadata and extractability.
 * @example
 * Check support, then sign and verify once with WebCrypto Ed25519.
 *
 * ```ts
 * if (await ed25519.isSupported()) {
 *   const { secretKey, publicKey } = await ed25519.keygen();
 *   const msg = new TextEncoder().encode('hello noble');
 *   const sig = await ed25519.sign(msg, secretKey);
 *   const isValid = await ed25519.verify(sig, msg, publicKey);
 * }
 * ```
 */
export const ed25519: WebCryptoEdDSA = /* @__PURE__ */ wrapEdDSA(
  'Ed25519',
  32,
  '302e020100300506032b657004220420'
);

/**
 * Friendly wrapper over built-in WebCrypto ed448.
 * Inherits the generic WebCrypto EdDSA caveats around JWK conversion metadata and extractability.
 * @example
 * Check support, then sign and verify once with WebCrypto Ed448.
 *
 * ```ts
 * if (await ed448.isSupported()) {
 *   const { secretKey, publicKey } = await ed448.keygen();
 *   const msg = new TextEncoder().encode('hello noble');
 *   const sig = await ed448.sign(msg, secretKey);
 *   const isValid = await ed448.verify(sig, msg, publicKey);
 * }
 * ```
 */
export const ed448: WebCryptoEdDSA = /* @__PURE__ */ wrapEdDSA(
  'Ed448',
  57,
  '3047020100300506032b6571043b0439'
);

/**
 * Friendly wrapper over built-in WebCrypto x25519 (ECDH over Curve25519).
 * Inherits the generic WebCrypto Montgomery caveat that runtime accepts more key formats than the
 * narrow public `Uint8Array` argument types suggest.
 * @example
 * Check support, then derive one shared secret with WebCrypto X25519.
 *
 * ```ts
 * if (await x25519.isSupported()) {
 *   const alice = await x25519.keygen();
 *   const bob = await x25519.keygen();
 *   const shared = await x25519.getSharedSecret(alice.secretKey, bob.publicKey);
 * }
 * ```
 */
export const x25519: WebCryptoMontgomery = /* @__PURE__ */ wrapMontgomery(
  'X25519',
  32,
  '302e020100300506032b656e04220420'
);

/**
 * Friendly wrapper over built-in WebCrypto x448 (ECDH over Curve448).
 * Inherits the generic WebCrypto Montgomery caveat that runtime accepts more key formats than the
 * narrow public `Uint8Array` argument types suggest.
 * @example
 * Check support, then derive one shared secret with WebCrypto X448.
 *
 * ```ts
 * if (await x448.isSupported()) {
 *   const alice = await x448.keygen();
 *   const bob = await x448.keygen();
 *   const shared = await x448.getSharedSecret(alice.secretKey, bob.publicKey);
 * }
 * ```
 */
export const x448: WebCryptoMontgomery = /* @__PURE__ */ wrapMontgomery(
  'X448',
  56,
  '3046020100300506032b656f043a0438'
);
