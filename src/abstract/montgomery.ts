/**
 * Montgomery curve methods. It's not really whole montgomery curve,
 * just bunch of very specific methods for X25519 / X448 from
 * [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748)
 * @module
 */
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */
import {
  abytes,
  aInRange,
  bitLen,
  bytesToNumberLE,
  copyBytes,
  numberToBytesLE,
  randomBytes,
  _getOwnOption,
  validateObject,
  type CryptoKeys,
} from '../utils.ts';
import { createKeygen, type CurveLengths } from './curve.ts';
import { mod } from './modular.ts';

const _0n = /* @__PURE__ */ BigInt(0);
const _1n = /* @__PURE__ */ BigInt(1);
const _2n = /* @__PURE__ */ BigInt(2);

/** Curve-specific hooks required to build one X25519/X448 helper. */
export type MontgomeryOpts = {
  /** Prime field modulus. */
  P: bigint;
  /** RFC 7748 variant name. */
  type: 'x25519' | 'x448';
  /**
   * Clamp or otherwise normalize one scalar byte string before use.
   * @param bytes - Raw secret scalar bytes.
   * @returns Adjusted scalar bytes ready for Montgomery multiplication.
   */
  adjustScalarBytes: (bytes: Uint8Array) => Uint8Array<ArrayBuffer>;
  /**
   * Invert one field element with exponentiation by `p - 2`.
   * @param x - Field element to invert.
   * @returns Multiplicative inverse of `x`.
   */
  powPminus2: (x: bigint) => bigint;
  /**
   * Optional randomness source for `keygen()` and `utils.randomSecretKey()`.
   * @param bytesLength - Requested byte length.
   * @returns Random bytes.
   */
  randomBytes?: (bytesLength?: number) => Uint8Array;
  /**
   * Optional fast fixed-base multiplication, replacing the Montgomery ladder in
   * `scalarMultBase()` / `getPublicKey()` only. Standard implementation computes `[k]B` on the
   * equivalent Edwards curve with cached base-point tables and maps the result back to a
   * Montgomery `u` coordinate (libsodium does the same for X25519); ~3x faster than the ladder.
   * @param k - Decoded, clamped scalar; guaranteed to be in the RFC 7748 clamped range.
   * @returns `u([k]G)` as an integer. Must return `0` when `[k]G` is the point at infinity
   *   (`k ≡ 0 mod n`) so the caller can reject it exactly like the ladder path does.
   */
  scalarMultBase?: (k: bigint) => bigint;
};

/** Public X25519/X448 ECDH API built on a Montgomery ladder. */
export type MontgomeryECDH = {
  /**
   * Multiply one scalar by one Montgomery `u` coordinate.
   * @param scalar - Secret scalar bytes.
   * @param u - Public Montgomery `u` coordinate.
   * @returns Shared point encoded as bytes.
   */
  scalarMult: (scalar: Uint8Array, u: Uint8Array) => Uint8Array<ArrayBuffer>;
  /**
   * Multiply one scalar by the curve base point.
   * @param scalar - Secret scalar bytes.
   * @returns Public key bytes.
   */
  scalarMultBase: (scalar: Uint8Array) => Uint8Array<ArrayBuffer>;
  /**
   * Derive a shared secret from a local secret key and peer public key.
   * @param secretKeyA - Local secret key bytes.
   * @param publicKeyB - Peer public key bytes.
   * Rejects low-order public inputs instead of returning the all-zero shared secret.
   * @returns Shared secret bytes.
   */
  getSharedSecret: (secretKeyA: Uint8Array, publicKeyB: Uint8Array) => Uint8Array<ArrayBuffer>;
  /**
   * Derive one public key from a secret key.
   * @param secretKey - Secret key bytes.
   * @returns Public key bytes.
   */
  getPublicKey: (secretKey: Uint8Array) => Uint8Array<ArrayBuffer>;
  /** Utility helpers for secret-key generation. */
  utils: {
    /** Generate one random secret key with the curve's expected byte length. */
    randomSecretKey: () => Uint8Array<ArrayBuffer>;
  };
  /** Encoded Montgomery base point `u`. */
  GuBytes: Uint8Array<ArrayBuffer>;
  /** Public lengths for keys and seeds. */
  lengths: CurveLengths;
  /**
   * Generate one random secret/public keypair.
   * @param seed - Optional seed bytes to use instead of random generation.
   * @returns Fresh secret/public keypair.
   */
  keygen: (seed?: Uint8Array) => {
    secretKey: Uint8Array<ArrayBuffer>;
    publicKey: Uint8Array<ArrayBuffer>;
  };
};

// cswap from RFC7748 "example code", adapted to BigInt.
//
// RFC: "dummy = mask(swap) AND (x_2 XOR x_3), where mask(swap) is the all-1 or all-0 word of the
// same length as x_2 and x_3". On fixed-width machine words both cases cost the same. BigInt has
// no fixed width, so a {0n, 1n} selector does not: V8 short-circuits `0n & v` and `v ^ 0n` to a
// no-op, while `(-1n) & v` is real work. The ladder calls this with swap = k_t XOR k_(t+1), which
// would make total running time depend on bit transitions of the secret scalar.
//
// To avoid V8's zero-operand short-circuit without paying two 256/448-bit multiplications and
// `% P` reductions per round, pin a sentinel bit `HIGH = 1n << (bitLen(P) + 2)` above all valid
// coordinates (`0 <= x < 2*P < HIGH`):
//   mask = HIGH                   (keep: bits below HIGH are 0)
//   mask = (HIGH << 1n) - 1n      (swap: bits below HIGH are 1)
//   t    = ((x_2 ^ x_3) | HIGH) & mask
//   x_2' = (x_2 | HIGH) ^ t
//   x_3' = (x_3 | HIGH) ^ t
// Every operand in `&` and `^` has the exact same fixed limb count (sentinel bit set), even when
// x_2 === 0n, x_3 === 0n, or swap === 0, and the sentinel bit cancels out automatically in the
// final XOR.

/**
 * Selector for cswap(): `HIGH` to keep, `(HIGH << 1n) - 1n` to swap, chosen by the low bit of
 * `swap`. Both masks share the exact same BigInt limb count so bitwise cswap never hits V8's
 * zero-operand short-circuit.
 * @param P - Field modulus.
 * @param swap - Value whose low bit selects; ignored above that bit.
 * @returns `HIGH` when the low bit is clear, `(HIGH << 1n) - 1n` when it is set.
 */
function cmask(P: bigint, swap: bigint): bigint {
  const high = _1n << BigInt(bitLen(P) + 2);
  const masks = [high, (high << _1n) - _1n];
  return masks[Number(swap & _1n)];
}

/**
 * Constant-width bitwise conditional swap of two non-negative coordinates `< 2*P`.
 * Keeps `(x_2, x_3)` when `mask === HIGH` and swaps them when `mask === (HIGH << 1n) - 1n`.
 * Both coordinates MUST satisfy `0 <= x < HIGH` (strictly above `2*P`, accommodating lazy
 * un-canonicalized ladder states).
 * @param P - Field modulus.
 * @returns A field-bound swap function taking mask, x_2, and x_3.
 */
function cswap(
  P: bigint
): (mask: bigint, x_2: bigint, x_3: bigint) => { x_2: bigint; x_3: bigint } {
  const high = _1n << BigInt(bitLen(P) + 2);
  return (mask: bigint, x_2: bigint, x_3: bigint): { x_2: bigint; x_3: bigint } => {
    const t = ((x_2 ^ x_3) | high) & mask;
    return { x_2: (x_2 | high) ^ t, x_3: (x_3 | high) ^ t };
  };
}

/** Internal helpers, exported for tests only. Not part of the public API. */
export const __TEST: { cmask: typeof cmask; cswap: typeof cswap } = /* @__PURE__ */ Object.freeze({
  cmask,
  cswap,
});

function validateOpts(curve: MontgomeryOpts) {
  // Validate constructor config eagerly, but do not call user-provided hooks here:
  // `randomBytes` may be transcript-backed or otherwise contextual. Runtime type checks are
  // enough to fail fast on malformed configs without consuming user state.
  validateObject(
    curve,
    {
      P: 'bigint',
      type: 'string',
      adjustScalarBytes: 'function',
      powPminus2: 'function',
    },
    {
      randomBytes: 'function',
      scalarMultBase: 'function',
    }
  );
  const c = curve as MontgomeryOpts;
  // Snapshot validated fields; optional hooks are read as own properties so Object.prototype
  // pollution is never consumed.
  return Object.freeze({
    ...c,
    P: c.P,
    type: c.type,
    adjustScalarBytes: c.adjustScalarBytes,
    powPminus2: c.powPminus2,
    randomBytes: _getOwnOption(c, 'randomBytes'),
    scalarMultBase: _getOwnOption(c, 'scalarMultBase'),
  } as const);
}

/**
 * @param curveDef - Montgomery curve definition.
 * @returns ECDH helper namespace.
 * @throws If the curve definition or derived shared point is invalid. {@link Error}
 * @example
 * Build an X25519 helper from curve parameters, then derive one public key.
 *
 * ```ts
 * import { montgomery } from '@noble/curves/abstract/montgomery.js';
 * const P = 2n ** 255n - 19n;
 * const mod = (num: bigint) => {
 *   const out = num % P;
 *   return out >= 0n ? out : out + P;
 * };
 * const pow = (num: bigint, power: bigint) => {
 *   let res = 1n;
 *   for (; power > 0n; power >>= 1n) {
 *     if (power & 1n) res = mod(res * num);
 *     num = mod(num * num);
 *   }
 *   return res;
 * };
 * const x25519 = montgomery({
 *   P,
 *   type: 'x25519',
 *   adjustScalarBytes(bytes: Uint8Array) {
 *     bytes[0] &= 248;
 *     bytes[31] &= 127;
 *     bytes[31] |= 64;
 *     return bytes;
 *   },
 *   powPminus2(x) {
 *     return pow(x, P - 2n);
 *   },
 * });
 * const publicKey = x25519.getPublicKey(new Uint8Array(32).fill(1));
 * ```
 */
export function montgomery(curveDef: MontgomeryOpts): MontgomeryECDH {
  const CURVE = validateOpts(curveDef);
  const { P, type, adjustScalarBytes, powPminus2, randomBytes: rand } = CURVE;
  const mulBaseHook = CURVE.scalarMultBase;
  const is25519 = type === 'x25519';
  if (!is25519 && type !== 'x448') throw new Error('invalid type');
  const randomBytes_ = rand === undefined ? randomBytes : rand;

  const montgomeryBits = is25519 ? 255 : 448;
  const fieldLen = is25519 ? 32 : 56;
  const Gu = is25519 ? BigInt(9) : BigInt(5);
  // RFC 7748 #5:
  // The constant a24 is (486662 - 2) / 4 = 121665 for curve25519/X25519 and
  // (156326 - 2) / 4 = 39081 for curve448/X448
  // const a = is25519 ? 486662n : 156326n;
  const a24 = is25519 ? BigInt(121665) : BigInt(39081);
  // RFC: x25519 "the resulting integer is of the form 2^254 plus
  // eight times a value between 0 and 2^251 - 1 (inclusive)"
  // x448: "2^447 plus four times a value between 0 and 2^445 - 1 (inclusive)"
  const minScalar = is25519 ? _2n ** BigInt(254) : _2n ** BigInt(447);
  const maxAdded = is25519
    ? BigInt(8) * (_2n ** BigInt(251) - _1n)
    : BigInt(4) * (_2n ** BigInt(445) - _1n);
  const maxScalar = minScalar + maxAdded + _1n; // (inclusive)
  const modP = (n: bigint) => mod(n, P);
  // Fast positive lazy reducer for the two RFC 7748 primes (output strictly < 2*P < HIGH),
  // avoiding V8 Knuth division (`% P`) inside the ladder loop. Custom primes fall back to `% P`.
  const P25519 = (_1n << BigInt(255)) - BigInt(19);
  const P448 = (_1n << BigInt(448)) - (_1n << BigInt(224)) - _1n;
  const P2 = _2n * P;
  const HIGH = _1n << BigInt(bitLen(P) + 2);
  const MASKS: readonly [bigint, bigint] = [HIGH, (HIGH << _1n) - _1n];
  let redP: (x: bigint) => bigint;
  if (P === P25519) {
    const M255 = (_1n << BigInt(255)) - _1n;
    const _19n = BigInt(19);
    const _255n = BigInt(255);
    redP = (x: bigint): bigint => {
      const r = (x & M255) + _19n * (x >> _255n);
      return (r & M255) + _19n * (r >> _255n);
    };
  } else if (P === P448) {
    const M448 = (_1n << BigInt(448)) - _1n;
    const _224n = BigInt(224);
    const _448n = BigInt(448);
    redP = (x: bigint): bigint => {
      let h = x >> _448n;
      let r = (x & M448) + (h << _224n) + h;
      h = r >> _448n;
      r = (r & M448) + (h << _224n) + h;
      h = r >> _448n;
      return h === _0n ? r : (r & M448) + (h << _224n) + h;
    };
  } else {
    redP = (x: bigint): bigint => x % P;
  }
  const GuBytes = encodeU(Gu);
  function encodeU(u: bigint): Uint8Array<ArrayBuffer> {
    return numberToBytesLE(modP(u), fieldLen);
  }
  function decodeU(u: Uint8Array): bigint {
    const _u = copyBytes(abytes(u, fieldLen, 'uCoordinate'));
    // RFC: When receiving such an array, implementations of X25519
    // (but not X448) MUST mask the most significant bit in the final byte.
    if (is25519) _u[31] &= 127; // 0b0111_1111
    // RFC: Implementations MUST accept non-canonical values and process them as
    // if they had been reduced modulo the field prime.  The non-canonical
    // values are 2^255 - 19 through 2^255 - 1 for X25519 and 2^448 - 2^224
    // - 1 through 2^448 - 1 for X448.
    return modP(bytesToNumberLE(_u));
  }
  function decodeScalarBytes(scalar: Uint8Array): Uint8Array<ArrayBuffer> {
    return adjustScalarBytes(copyBytes(abytes(scalar, fieldLen, 'scalar')));
  }
  function decodeScalar(scalar: Uint8Array): bigint {
    return bytesToNumberLE(decodeScalarBytes(scalar));
  }
  /**
   * u coordinates whose order divides the cofactor, on the curve and on its quadratic twist -
   * the ladder sends every one of them to zero. Same blocklist libsodium and post-CVE-2017-0379
   * Libgcrypt carry. decodeU() reduces mod P first, so the non-canonical encodings P and P + 1
   * collapse onto 0 and 1, and `type` admits no curve beyond these two, so both lists are total.
   *
   * Complete by construction: x-only doubling sends u to (u^2 - 1)^2 / 4u(u^2 + a*u + 1). Order 4
   * therefore needs (u^2 - 1)^2 === 0, i.e. u = +-1; order 2 needs u(u^2 + a*u + 1) === 0, and
   * a^2 - 4 is a non-residue on both curves, leaving u = 0. curve448 stops there (cofactor 4);
   * curve25519 (cofactor 8) adds the two order-8 roots below. Cross-checked by clearing the
   * cofactor with those same doublings over 200k random u: no sixth value exists.
   */
  const lowOrderU = new Set(
    is25519
      ? [
          _0n,
          _1n,
          P - _1n,
          BigInt('325606250916557431795983626356110631294008115727848805560023387167927233504'),
          BigInt('39382357235489614581723060781553021112529911719440698176882885853963445705823'),
        ]
      : [_0n, _1n, P - _1n]
  );
  function scalarMult(scalar: Uint8Array, u: Uint8Array): Uint8Array<ArrayBuffer> {
    // Some public keys are useless, of low-order. Curve author doesn't think
    // it needs to be validated, but we do it nonetheless.
    // https://cr.yp.to/ecdh.html#validate
    //
    // Reject them BEFORE the ladder. RFC 7748 #6.1 also permits detecting them from the
    // all-zero output, but that first runs all 255 rounds against the long-term secret,
    // handing an unauthenticated attacker a free timing oracle. Low-order inputs also drive
    // the ladder into a degenerate state (x_2 + z_2 === 0) whose extra zero-operand
    // multiplications amplify any residual key-dependent timing.
    const pointU = decodeU(u);
    if (lowOrderU.has(pointU)) throw new Error('invalid private or public key received');
    const pu = montgomeryLadder(pointU, decodeScalarBytes(scalar));
    // Unreachable for RFC 7748 clamped scalars, which are cofactor multiples smaller than the
    // group order; kept because adjustScalarBytes is caller-supplied.
    if (pu === _0n) throw new Error('invalid private or public key received');
    return encodeU(pu);
  }
  // Computes public key from private. By doing scalar multiplication of base point.
  // With a curve-provided fixed-base hook (Edwards tables), the ladder is skipped, but the
  // contract — scalar validation, low-order rejection, encoding — stays identical.
  function scalarMultBase(scalar: Uint8Array): Uint8Array<ArrayBuffer> {
    if (mulBaseHook === undefined) return scalarMult(scalar, GuBytes);
    const k = decodeScalar(scalar);
    aInRange('scalar', k, minScalar, maxScalar);
    const pu = modP(mulBaseHook(k));
    if (pu === _0n) throw new Error('invalid private or public key received');
    return encodeU(pu);
  }
  const getPublicKey = scalarMultBase;
  const getSharedSecret = scalarMult;

  /**
   * Montgomery x-only multiplication ladder for the selected X25519/X448 curve.
   * @param u - decoded Montgomery u coordinate for the selected curve
   * @param scBytes - clamped secret scalar bytes
   * @returns resulting Montgomery u coordinate for the selected curve
   */
  function montgomeryLadder(u: bigint, scBytes: Uint8Array): bigint {
    aInRange('u', u, _0n, P);
    aInRange('scalar', bytesToNumberLE(scBytes), minScalar, maxScalar);
    // Use a full-width representative so the z_3 product needs reduction for every
    // nonzero factor, even when the peer sends a small u. Keep x_3 reduced.
    const x_1 = P + u;
    let x_2 = _1n;
    let z_2 = _0n;
    let x_3 = u;
    let z_3 = _1n;
    // RFC 7748 §5 ladder: track previous bit as Smi to avoid per-round BigInt shifts,
    // use fixed-width bitwise cswap, and keep all intermediate differences positive (+2P)
    // so every product hits the positive fast prime reducer without `% P`.
    let prevBit = 0;
    for (let t = montgomeryBits - 1; t >= 0; t--) {
      const bit = (scBytes[t >>> 3] >>> (t & 7)) & 1;
      const mask = MASKS[bit ^ prevBit];
      prevBit = bit;
      let tx = ((x_2 ^ x_3) | HIGH) & mask;
      x_2 = (x_2 | HIGH) ^ tx;
      x_3 = (x_3 | HIGH) ^ tx;
      let tz = ((z_2 ^ z_3) | HIGH) & mask;
      z_2 = (z_2 | HIGH) ^ tz;
      z_3 = (z_3 | HIGH) ^ tz;

      const A = x_2 + z_2;
      const AA = redP(A * A);
      const B = P2 + x_2 - z_2;
      const BB = redP(B * B);
      const E = P2 + AA - BB;
      const C = x_3 + z_3;
      const D = P2 + x_3 - z_3;
      const DA = redP(D * A);
      const CB = redP(C * B);
      const dacb = DA + CB;
      const da_cb = P2 + DA - CB;
      x_3 = redP(dacb * dacb);
      z_3 = redP(x_1 * redP(da_cb * da_cb));
      x_2 = redP(AA * BB);
      z_2 = redP(E * (AA + redP(a24 * E)));
    }
    // trailing cswap: RFC's `swap` holds k_0 here (`prevBit`)
    const mask = MASKS[prevBit];
    const tx = ((x_2 ^ x_3) | HIGH) & mask;
    x_2 = (x_2 | HIGH) ^ tx;
    const tz = ((z_2 ^ z_3) | HIGH) & mask;
    z_2 = (z_2 | HIGH) ^ tz;
    const z2 = powPminus2(modP(z_2));
    return modP(modP(x_2) * z2); // Return x_2 * (z_2^(p - 2))
  }
  const lengths = {
    secretKey: fieldLen,
    publicKey: fieldLen,
    seed: fieldLen,
  };
  const randomSecretKey = (seed?: Uint8Array): Uint8Array<ArrayBuffer> => {
    seed = seed === undefined ? randomBytes_(fieldLen) : seed;
    abytes(seed, lengths.seed, 'seed');
    // Reuse caller-supplied seed bytes verbatim; clamping is deferred until
    // decodeScalar(...) when the secret key is actually used.
    return seed as Uint8Array<ArrayBuffer>;
  };
  const utils = { randomSecretKey };
  Object.freeze(lengths);
  Object.freeze(utils);

  return Object.freeze({
    keygen: createKeygen(randomSecretKey, getPublicKey),
    getSharedSecret,
    getPublicKey,
    scalarMult,
    scalarMultBase,
    utils,
    GuBytes: GuBytes.slice(),
    lengths,
  }) satisfies CryptoKeys;
}
