/**
 * Twisted Edwards curve. The formula is: ax² + y² = 1 + dx²y².
 * For design rationale of types / exports, see weierstrass module documentation.
 * Untwisted Edwards curves exist, but they aren't used in real-world protocols.
 * @module
 */
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */
import {
  abool,
  abytes,
  aInRange,
  asafenumber,
  bitLen,
  bytesToHex,
  bytesToNumberBE,
  bytesToNumberLE,
  concatBytes,
  copyBytes,
  _getOwnOption,
  hexToBytes,
  isBytes,
  notImplemented,
  validateObject,
  randomBytes as wcRandomBytes,
  type FHash,
  type Signer,
} from '../utils.ts';
import {
  createCurveFields,
  createKeygen,
  normalizeZ,
  probeRandomBytes,
  ScalarMultiplier,
  validatePointCons,
  type AffinePoint,
  type CurveLengths,
  type CurvePoint,
  type CurvePointCons,
} from './curve.ts';
import { FpInvertBatch, FpLegendre, type IField } from './modular.ts';

// Be friendly to bad ECMAScript parsers by not using bigint literals
// prettier-ignore
const _0n = /* @__PURE__ */ BigInt(0), _1n = /* @__PURE__ */ BigInt(1), _2n = /* @__PURE__ */ BigInt(2), _4n = /* @__PURE__ */ BigInt(4), _8n = /* @__PURE__ */ BigInt(8);

/** Extended Edwards point with X/Y/Z/T coordinates. */
export interface EdwardsPoint extends CurvePoint<bigint, EdwardsPoint> {
  /** extended X coordinate. Different from affine x. */
  readonly X: bigint;
  /** extended Y coordinate. Different from affine y. */
  readonly Y: bigint;
  /** extended Z coordinate */
  readonly Z: bigint;
  /** extended T coordinate */
  readonly T: bigint;
}
/** Constructor and decoding helpers for extended Edwards points. */
export interface EdwardsPointCons extends CurvePointCons<EdwardsPoint> {
  /** Create a point from extended X/Y/Z/T coordinates without validation. */
  new (X: bigint, Y: bigint, Z: bigint, T: bigint): EdwardsPoint;
  /**
   * Return the curve parameters used by this point constructor.
   * @returns Curve parameters.
   */
  CURVE(): EdwardsOpts;
  /**
   * Decode a point from bytes, optionally using ZIP-215 rules.
   * @param bytes - Encoded point bytes.
   * @param zip215 - Whether to accept ZIP-215 encodings.
   * @returns Decoded Edwards point.
   */
  fromBytes(bytes: Uint8Array, zip215?: boolean): EdwardsPoint;
  /**
   * Decode a point from hex, optionally using ZIP-215 rules.
   * @param hex - Encoded point hex.
   * @param zip215 - Whether to accept ZIP-215 encodings.
   * @returns Decoded Edwards point.
   */
  fromHex(hex: string, zip215?: boolean): EdwardsPoint;
}

/**
 * Twisted Edwards curve options.
 *
 * * a: formula param
 * * d: formula param
 * * p: prime characteristic (order) of finite field, in which arithmetics is done
 * * n: order of prime subgroup a.k.a total amount of valid curve points
 * * h: cofactor. h*n is group order; n is subgroup order
 * * Gx: x coordinate of generator point a.k.a. base point
 * * Gy: y coordinate of generator point
 */
export type EdwardsOpts = Readonly<{
  /** Base-field modulus. */
  p: bigint;
  /** Prime subgroup order. */
  n: bigint;
  /** Curve cofactor. */
  h: bigint;
  /** Edwards curve parameter `a`. */
  a: bigint;
  /** Edwards curve parameter `d`. */
  d: bigint;
  /** Generator x coordinate. */
  Gx: bigint;
  /** Generator y coordinate. */
  Gy: bigint;
}>;

/**
 * Extra curve options for Twisted Edwards.
 *
 * * Fp: redefined Field over curve.p
 * * Fn: redefined Field over curve.n
 * * uvRatio: helper function for decompression, calculating √(u/v)
 */
export type EdwardsExtraOpts = Partial<{
  /** Optional little-endian base field with a spare top bit for the sign of x. */
  Fp: IField<bigint>;
  /** Optional scalar-field override. */
  Fn: IField<bigint>;
  /** Whether field encodings are little-endian. */
  FpFnLE: boolean;
  /** Square-root ratio helper used during point decompression. */
  uvRatio: (u: bigint, v: bigint) => { isValid: boolean; value: bigint };
  /** RNG override used for scalar blinding. */
  randomBytes: (bytesLength?: number) => Uint8Array;
}>;

/**
 * EdDSA (Edwards Digital Signature algorithm) options.
 *
 * * hash: hash function used to hash secret keys and messages
 * * adjustScalarBytes: clears bits to get valid field element
 * * domain: Used for hashing
 * * mapToCurve: for hash-to-curve standard
 * * prehash: RFC 8032 pre-hashing of messages to sign() / verify()
 * * randomBytes: function generating random bytes, used for randomSecretKey
 */
export type EdDSAOpts = Partial<{
  /** Clamp or otherwise normalize secret-scalar bytes before reducing mod `n`. */
  adjustScalarBytes: (bytes: Uint8Array) => Uint8Array<ArrayBuffer>;
  /** Domain-separation helper for contexts and prehash mode. */
  domain: (data: Uint8Array, ctx: Uint8Array, phflag: boolean) => Uint8Array<ArrayBuffer>;
  /** Optional hash-to-curve mapper for protocols like Ristretto hash-to-group. */
  mapToCurve: (scalar: bigint[]) => AffinePoint<bigint>;
  /** Optional conversion from this Edwards curve to a birational/isogenous Montgomery curve. */
  toMontgomery: (point: EdwardsPoint) => Uint8Array<ArrayBuffer>;
  /** Optional secret-key conversion for the same Montgomery curve as `toMontgomery`. */
  toMontgomerySecret: (secretKey: Uint8Array) => Uint8Array<ArrayBuffer>;
  /** Optional prehash function used before signing or verifying messages. */
  prehash: FHash;
  /** Default verification decoding policy. ZIP-215 is more permissive than RFC 8032 / NIST. */
  zip215: boolean;
  /** RNG override used by helper constructors. */
  randomBytes: (bytesLength?: number) => Uint8Array;
}>;

/**
 * EdDSA (Edwards Digital Signature algorithm) helper namespace.
 * Allows creating and verifying signatures, and deriving public keys.
 */
export interface EdDSA {
  /**
   * Generate a secret/public key pair.
   * @param seed - Optional seed material.
   * @returns Secret/public key pair.
   */
  keygen: (seed?: Uint8Array) => {
    secretKey: Uint8Array<ArrayBuffer>;
    publicKey: Uint8Array<ArrayBuffer>;
  };
  /**
   * Derive the public key from a secret key.
   * @param secretKey - Secret key bytes.
   * @returns Encoded public key.
   */
  getPublicKey: (secretKey: Uint8Array) => Uint8Array<ArrayBuffer>;
  /**
   * Sign a message with an EdDSA secret key.
   * @param message - Message bytes.
   * @param secretKey - Secret key bytes.
   * @param options - Optional signature tweaks:
   *   - `context` (optional): Domain-separation context for Ed25519ctx/Ed448.
   * @returns Encoded signature bytes.
   */
  sign: (
    message: Uint8Array,
    secretKey: Uint8Array,
    options?: { context?: Uint8Array }
  ) => Uint8Array<ArrayBuffer>;
  /**
   * Verify a signature against a message and public key.
   * @param sig - Encoded signature bytes.
   * @param message - Message bytes.
   * @param publicKey - Encoded public key.
   * @param options - Optional verification tweaks:
   *   - `context` (optional): Domain-separation context for Ed25519ctx/Ed448.
   *   - `zip215` (optional): Whether to accept ZIP-215 encodings.
   * @throws Malformed argument or option types may throw; `false` means well-formed inputs
   *   failed verification. {@link Error}
   * @returns Whether the signature is valid.
   */
  verify: (
    sig: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
    options?: { context?: Uint8Array; zip215?: boolean }
  ) => boolean;
  /** Point constructor used by this signature scheme. */
  Point: EdwardsPointCons;
  /** Helper utilities for key validation and Montgomery conversion. */
  utils: {
    /**
     * Generate a valid random secret key.
     * Optional seed bytes are only length-checked and returned unchanged.
     */
    randomSecretKey: (seed?: Uint8Array) => Uint8Array<ArrayBuffer>;
    /** Check whether a secret key has the expected encoding. */
    isValidSecretKey: (secretKey: Uint8Array) => boolean;
    /** Check whether a public key decodes to a valid point. */
    isValidPublicKey: (publicKey: Uint8Array, zip215?: boolean) => boolean;

    /**
     * Converts ed public key to x public key.
     * Throws when the Edwards curve has no supported Montgomery conversion.
     *
     * There is NO `fromMontgomery`:
     * - There are 2 valid ed25519 points for every x25519, with flipped coordinate
     * - Sometimes there are 0 valid ed25519 points, because x25519 *additionally*
     *   accepts inputs on the quadratic twist, which can't be moved to ed25519
     *
     * @example
     * Converts ed public key to x public key.
     *
     * ```js
     * const someonesPub_ed = ed25519.getPublicKey(ed25519.utils.randomSecretKey());
     * const someonesPub = ed25519.utils.toMontgomery(someonesPub);
     * const aPriv = x25519.utils.randomSecretKey();
     * const shared = x25519.getSharedSecret(aPriv, someonesPub)
     * ```
     */
    toMontgomery: (publicKey: Uint8Array) => Uint8Array<ArrayBuffer>;
    /**
     * Converts ed secret key to x secret key.
     * Throws when the Edwards curve has no supported Montgomery conversion.
     * @example
     * Converts ed secret key to x secret key.
     *
     * ```js
     * const someonesPub = x25519.getPublicKey(x25519.utils.randomSecretKey());
     * const aPriv_ed = ed25519.utils.randomSecretKey();
     * const aPriv = ed25519.utils.toMontgomerySecret(aPriv_ed);
     * const shared = x25519.getSharedSecret(aPriv, someonesPub)
     * ```
     */
    toMontgomerySecret: (secretKey: Uint8Array) => Uint8Array<ArrayBuffer>;
    /** Return the expanded private key components used by RFC8032 signing. */
    getExtendedPublicKey: (key: Uint8Array) => {
      head: Uint8Array<ArrayBuffer>;
      prefix: Uint8Array<ArrayBuffer>;
      scalar: bigint;
      point: EdwardsPoint;
      pointBytes: Uint8Array<ArrayBuffer>;
    };
  };
  /** Byte lengths for keys and signatures exposed by this scheme. */
  lengths: CurveLengths;
}

// Internal fast-verify hook registered by edwards() and consumed by eddsa(), avoiding public API
// additions on Point / Point.prototype.
type EdFastVerify = (R: EdwardsPoint, A: EdwardsPoint, s: bigint, k: bigint) => boolean;
const ED_FAST_VERIFY = new WeakMap<EdwardsPointCons, EdFastVerify>();

function edWnafDigits(n: bigint, W: number): number[] {
  const size = 1 << W;
  const half = size >> 1;
  const mask = BigInt(size - 1);
  const d: number[] = [];
  while (n > _0n) {
    let w = 0;
    if (n & _1n) {
      w = Number(n & mask);
      if (w >= half) w -= size;
      n -= BigInt(w);
    }
    d.push(w);
    n >>= _1n;
  }
  return d;
}

// Half-GCD (truncated Extended Euclidean Algorithm): finds (v1, v2) with 0 < v1 <= ceil(sqrt(n)),
// |v2| < bound ~ sqrt(n), and v1 * k ≡ v2 (mod n). Halves the doubling chain in EdDSA verify.
function halfGcd(k: bigint, n: bigint): { v1: bigint; v2: bigint } {
  const bound = _1n << BigInt((bitLen(n) + 1) >> 1);
  let r0 = n;
  let r1 = k;
  let t0 = _0n;
  let t1 = _1n;
  while (r1 >= bound) {
    const q = r0 / r1;
    const r2 = r0 - q * r1;
    const t2 = t0 - q * t1;
    r0 = r1;
    r1 = r2;
    t0 = t1;
    t1 = t2;
  }
  return t1 < _0n ? { v1: -t1, v2: -r1 } : { v1: t1, v2: r1 };
}

// Affine Edwards-equation check only; this does not prove subgroup membership, canonical
// encoding, prime-order base-point requirements, or identity exclusion.
function isEdValidXY(Fp: IField<bigint>, CURVE: EdwardsOpts, x: bigint, y: bigint): boolean {
  const x2 = Fp.sqr(x);
  const y2 = Fp.sqr(y);
  const left = Fp.add(Fp.mul(CURVE.a, x2), y2);
  const right = Fp.add(Fp.ONE, Fp.mul(CURVE.d, Fp.mul(x2, y2)));
  return Fp.eql(left, right);
}

/**
 * @param params - Curve parameters. See {@link EdwardsOpts}.
 * @param extraOpts - Optional helpers and overrides. See {@link EdwardsExtraOpts}.
 * @returns Edwards point constructor. Generator validation here only checks
 *   that `(Gx, Gy)` satisfies the affine Edwards equation.
 *   RFC 8032 base-point constraints like `B != (0,1)` and `[L]B = 0`
 *   are left to the caller's chosen parameters, since eager subgroup
 *   validation here adds about 10-15ms to heavyweight imports like ed448.
 *   The returned constructor also eagerly marks `Point.BASE` for W=6
 *   precompute caching. Some code paths still assume
 *   `Fp.BYTES === Fn.BYTES`, so mismatched byte lengths are not fully audited here.
 * @throws If the curve parameters or Edwards overrides are invalid. {@link Error}
 * @example
 * ```ts
 * import { edwards } from '@noble/curves/abstract/edwards.js';
 * import { jubjub } from '@noble/curves/misc.js';
 * // Build a point constructor from explicit curve parameters, then use its base point.
 * const Point = edwards(jubjub.Point.CURVE());
 * Point.BASE.toHex();
 * ```
 */
export function edwards(params: EdwardsOpts, extraOpts: EdwardsExtraOpts = {}): EdwardsPointCons {
  validateObject(extraOpts as any, {}, { FpFnLE: 'boolean' }, 'extraOpts');
  const opts = extraOpts as EdwardsExtraOpts;
  const validated = createCurveFields(
    'edwards',
    params as EdwardsOpts,
    opts,
    _getOwnOption(opts, 'FpFnLE')
  );
  const { Fp, Fn } = validated;
  let CURVE = validated.CURVE as EdwardsOpts;
  const { h: cofactor } = CURVE;
  // The unified add-2008-hwcd formulas (see EdwardsPoint.add/double) are complete —
  // exception-free for every input pair — only when a is a square and d a non-square in Fp
  // (Bernstein–Birkner–Joye–Lange–Peters, "Twisted Edwards curves", thm 3.3). The constant-time
  // kernels in curve.ts assume completeness, so an incomplete curve could silently produce
  // wrong results on exceptional inputs. Fail construction instead.
  if (FpLegendre(Fp, CURVE.a) !== 1)
    throw new Error('edwards: CURVE.a must be a square in Fp for complete addition formulas');
  if (FpLegendre(Fp, CURVE.d) !== -1)
    throw new Error('edwards: CURVE.d must be a non-square in Fp for complete addition formulas');
  validateObject(opts, {}, { uvRatio: 'function', randomBytes: 'function' });
  const randomBytes = _getOwnOption(opts, 'randomBytes') ?? wcRandomBytes;
  const uvRatioOpt = _getOwnOption(opts, 'uvRatio');

  // The ZIP-215 bound follows the base-field byte container.
  const MASK = _2n << (BigInt(Fp.BYTES * 8) - _1n);
  if (!Fp.isLE) throw new RangeError('edwards: Fp must be little-endian');
  if (Fp.ORDER >= MASK >> _1n)
    throw new RangeError('edwards: Fp needs a spare top bit for the sign of x, use wider Fp');

  function isOdd(n: bigint): boolean {
    if (!Fp.isOdd) throw new Error('Field does not have .isOdd()');
    return Fp.isOdd(n);
  }

  // sqrt(u/v)
  const uvRatio =
    uvRatioOpt === undefined
      ? (u: bigint, v: bigint) => {
          try {
            return { isValid: true, value: Fp.sqrt(Fp.div(u, v)) };
          } catch (e) {
            return { isValid: false, value: _0n };
          }
        }
      : uvRatioOpt;

  // Validate whether the passed curve params are valid.
  // equation ax² + y² = 1 + dx²y² should work for generator point.
  if (!isEdValidXY(Fp, CURVE, CURVE.Gx, CURVE.Gy))
    throw new Error('bad curve params: generator point');

  // Multiplication by param `a` sits on the double() / add() hot paths. For the common twists
  // a=-1 (ed25519, jubjub) and a=1 (ed448) the full field multiplication is replaced with
  // negation / identity, and dedicated Niels / mixed-add / skip-T doubling formulas apply.
  const isAm1 = Fp.eql(CURVE.a, Fp.neg(Fp.ONE));
  const isA1 = Fp.eql(CURVE.a, Fp.ONE);
  const d2 = Fp.add(CURVE.d, CURVE.d);
  const mulA = isAm1
    ? (x: bigint): bigint => Fp.neg(x)
    : isA1
      ? (x: bigint): bigint => x
      : (x: bigint): bigint => Fp.mul(CURVE.a, x);

  // Fast internal projective/extended kernels (no intermediate Point allocations or T3 on
  // consecutive doublings). `dblNoT` omits T3 = E*H (7 ops vs 8 ops).
  function dblNoT(X1: bigint, Y1: bigint, Z1: bigint): [bigint, bigint, bigint] {
    if (isA1) {
      // dbl-2008-bbjlp (a = 1): 3M + 4S
      const x1y1 = Fp.addN(X1, Y1);
      const B = Fp.sqr(x1y1);
      const C = Fp.sqr(X1);
      const D = Fp.sqr(Y1);
      const E = Fp.addN(C, D);
      const H = Fp.sqr(Z1);
      const J = Fp.subN(E, Fp.addN(H, H));
      return [Fp.mul(Fp.subN(B, E), J), Fp.mul(E, Fp.subN(C, D)), Fp.mul(E, J)];
    }
    const A = Fp.sqr(X1);
    const B = Fp.sqr(Y1);
    const C = Fp.mul(Fp.sqr(Z1), _2n);
    const D = mulA(A);
    const x1y1 = Fp.addN(X1, Y1);
    const E = Fp.sub(Fp.subN(Fp.sqr(x1y1), A), B);
    const G = Fp.addN(D, B);
    const F = Fp.subN(G, C);
    const H = Fp.subN(D, B);
    return [Fp.mul(E, F), Fp.mul(G, H), Fp.mul(F, G)];
  }
  function dblWithT(X1: bigint, Y1: bigint, Z1: bigint): [bigint, bigint, bigint, bigint] {
    if (isA1) {
      const x1y1 = Fp.addN(X1, Y1);
      const B = Fp.sqr(x1y1);
      const C = Fp.sqr(X1);
      const D = Fp.sqr(Y1);
      const E = Fp.addN(C, D);
      const H = Fp.sqr(Z1);
      const J = Fp.subN(E, Fp.addN(H, H));
      const bme = Fp.subN(B, E);
      const cmd = Fp.subN(C, D);
      return [Fp.mul(bme, J), Fp.mul(E, cmd), Fp.mul(E, J), Fp.mul(bme, cmd)];
    }
    const A = Fp.sqr(X1);
    const B = Fp.sqr(Y1);
    const C = Fp.mul(Fp.sqr(Z1), _2n);
    const D = mulA(A);
    const x1y1 = Fp.addN(X1, Y1);
    const E = Fp.sub(Fp.subN(Fp.sqr(x1y1), A), B);
    const G = Fp.addN(D, B);
    const F = Fp.subN(G, C);
    const H = Fp.subN(D, B);
    return [Fp.mul(E, F), Fp.mul(G, H), Fp.mul(F, G), Fp.mul(E, H)];
  }
  function addExtRaw(
    X1: bigint, Y1: bigint, Z1: bigint, T1: bigint,
    X2: bigint, Y2: bigint, Z2: bigint, T2: bigint
  ): [bigint, bigint, bigint, bigint] {
    if (isAm1) {
      // add-2008-hwcd-3 (a = -1, complete): 8M + 1*(2d)
      const A = Fp.mul(Fp.subN(Y1, X1), Fp.subN(Y2, X2));
      const B = Fp.mul(Fp.addN(Y1, X1), Fp.addN(Y2, X2));
      const C = Fp.mul(Fp.mul(T1, d2), T2);
      const z1z2 = Fp.mul(Z1, Z2);
      const D = Fp.addN(z1z2, z1z2);
      const E = Fp.subN(B, A);
      const F = Fp.subN(D, C);
      const G = Fp.addN(D, C);
      const H = Fp.addN(B, A);
      return [Fp.mul(E, F), Fp.mul(G, H), Fp.mul(F, G), Fp.mul(E, H)];
    }
    const { d } = CURVE;
    const A = Fp.mul(X1, X2);
    const B = Fp.mul(Y1, Y2);
    const C = Fp.mul(Fp.mul(T1, d), T2);
    const D = Fp.mul(Z1, Z2);
    const E = Fp.sub(Fp.subN(Fp.mulN(Fp.addN(X1, Y1), Fp.addN(X2, Y2)), A), B);
    const F = Fp.subN(D, C);
    const G = Fp.addN(D, C);
    const H = Fp.sub(B, mulA(A));
    return [Fp.mul(E, F), Fp.mul(G, H), Fp.mul(F, G), Fp.mul(E, H)];
  }
  // Mixed affine addition (Z2 = 1):
  // - For a = -1 (Niels): table stores (u = y+x, v = y-x, w = 2*d*x*y); 7M (6M without T3).
  // - For a != -1 (e.g. Ed448 a = 1): table stores (u = x, v = y, w = d*x*y); 8M (7M without T3).
  type EdMixedTable = { u: bigint[]; v: bigint[]; w: bigint[] };
  function buildOddMixedTable(p: Point, count: number): EdMixedTable {
    const [dX, dY, dZ, dT] = dblWithT(p.X, p.Y, p.Z);
    const Xs: bigint[] = new Array(count);
    const Ys: bigint[] = new Array(count);
    const Zs: bigint[] = new Array(count);
    let cX = p.X, cY = p.Y, cZ = p.Z, cT = p.T;
    Xs[0] = cX; Ys[0] = cY; Zs[0] = cZ;
    for (let i = 1; i < count; i++) {
      [cX, cY, cZ, cT] = addExtRaw(cX, cY, cZ, cT, dX, dY, dZ, dT);
      Xs[i] = cX; Ys[i] = cY; Zs[i] = cZ;
    }
    const invZ = FpInvertBatch(Fp, Zs, true);
    const u: bigint[] = new Array(count);
    const v: bigint[] = new Array(count);
    const w: bigint[] = new Array(count);
    const { d } = CURVE;
    for (let i = 0; i < count; i++) {
      const iz = invZ[i];
      const x = Fp.mul(Xs[i], iz);
      const y = Fp.mul(Ys[i], iz);
      if (isAm1) {
        u[i] = Fp.add(y, x);
        v[i] = Fp.sub(y, x);
        w[i] = Fp.mul(Fp.mul(x, y), d2);
      } else {
        u[i] = x;
        v[i] = y;
        w[i] = Fp.mul(Fp.mul(x, y), d);
      }
    }
    return { u, v, w };
  }
  function addMixedRaw(
    X1: bigint, Y1: bigint, Z1: bigint, T1: bigint,
    u2: bigint, v2: bigint, w2: bigint,
    neg: boolean,
    needT: boolean
  ): [bigint, bigint, bigint, bigint] {
    if (isAm1) {
      // Negating Niels (y+x, y-x, 2dxy) swaps (u2, v2) and negates w2.
      const ypx = neg ? v2 : u2;
      const ymx = neg ? u2 : v2;
      const t2d = neg ? Fp.neg(w2) : w2;
      const A = Fp.mul(Fp.subN(Y1, X1), ymx);
      const B = Fp.mul(Fp.addN(Y1, X1), ypx);
      const C = Fp.mul(T1, t2d);
      const D = Fp.addN(Z1, Z1);
      const E = Fp.subN(B, A);
      const F = Fp.subN(D, C);
      const G = Fp.addN(D, C);
      const H = Fp.addN(B, A);
      return [Fp.mul(E, F), Fp.mul(G, H), Fp.mul(F, G), needT ? Fp.mul(E, H) : _0n];
    }
    const x2 = neg ? Fp.neg(u2) : u2;
    const y2 = v2;
    const dT2 = neg ? Fp.neg(w2) : w2;
    const A = Fp.mul(X1, x2);
    const B = Fp.mul(Y1, y2);
    const C = Fp.mul(T1, dT2);
    const D = Z1;
    const E = Fp.sub(Fp.subN(Fp.mulN(Fp.addN(X1, Y1), Fp.addN(x2, y2)), A), B);
    const F = Fp.subN(D, C);
    const G = Fp.addN(D, C);
    const H = Fp.sub(B, mulA(A));
    return [Fp.mul(E, F), Fp.mul(G, H), Fp.mul(F, G), needT ? Fp.mul(E, H) : _0n];
  }
  // Shared vartime walk with batch-normalized Niels/mixed tables and skip-T doublings.
  function edWalkUnsafe(points: Point[], scalars: bigint[], W: number): [bigint, bigint, bigint, bigint] {
    const count = 1 << (W - 2);
    const tables = points.map((p) => buildOddMixedTable(p, count));
    const digits = scalars.map((s) => edWnafDigits(s, W));
    let max = 0;
    for (const d of digits) if (d.length > max) max = d.length;
    let X = _0n, Y = _1n, Z = _1n, T = _0n;
    const nPts = digits.length;
    for (let bit = max - 1; bit >= 0; bit--) {
      // Find last active point at this bit so intermediate adds can also omit T3.
      let lastActive = -1;
      for (let i = 0; i < nPts; i++) if (digits[i][bit]) lastActive = i;
      const needT = lastActive !== -1 || bit === 0;
      if (bit !== max - 1) {
        if (needT) [X, Y, Z, T] = dblWithT(X, Y, Z);
        else [X, Y, Z] = dblNoT(X, Y, Z);
      }
      for (let i = 0; i < nPts; i++) {
        const w = digits[i][bit];
        if (w) {
          const idx = (Math.abs(w) - 1) >> 1;
          const tab = tables[i];
          const outT = i < lastActive || bit === 0;
          [X, Y, Z, T] = addMixedRaw(X, Y, Z, T, tab.u[idx], tab.v[idx], tab.w[idx], w < 0, outT);
        }
      }
    }
    return [X, Y, Z, T];
  }

  const CURVE_ORDER = CURVE.n;
  const ctBlindRng =
    Fn.BITS >= 64 && (CURVE_ORDER & _1n) === _1n ? probeRandomBytes(randomBytes, 16) : undefined;
  let baseHasPrimeOrder: boolean | undefined;
  function isPrimeOrderPoint(point: Point): boolean {
    if (cofactor === _1n) return true;
    if (point !== Point.BASE) return false;
    if (baseHasPrimeOrder === undefined) {
      const [X, Y, Z] = edWalkUnsafe([Point.BASE], [CURVE_ORDER], 4);
      baseHasPrimeOrder = Fp.is0(X) && Fp.eql(Y, Z);
    }
    return baseHasPrimeOrder;
  }

  function combParams(W: number): { v: number; t: number } | undefined {
    if (W < 4) return undefined;
    const v = W >= 6 ? 8 : 4;
    const t = Math.min(W + 2, 10);
    return { v, t };
  }

  type EdCombEntry = {
    W: number;
    blinded: boolean;
    v: number;
    t: number;
    d: number;
    e: number;
    half: number;
    offsetBig: bigint;
    tabU: bigint[];
    tabV: bigint[];
    tabW: bigint[];
  };
  const combCache = new WeakMap<Point, EdCombEntry[]>();

  function buildEdComb(point: Point, W: number, blinded: boolean): EdCombEntry | undefined {
    const params = combParams(W);
    if (!params) return undefined;
    const { v, t } = params;
    const totalBits = blinded ? Fn.BITS + 128 : Fn.BITS + 1;
    const d = Math.ceil(totalBits / t);
    const e = Math.ceil(d / v);
    const half = 1 << (t - 1);
    const maxPow = (t - 1) * d + (v - 1) * e + 1;
    const powX: bigint[] = new Array(maxPow + 1);
    const powY: bigint[] = new Array(maxPow + 1);
    const powZ: bigint[] = new Array(maxPow + 1);
    powX[0] = point.X;
    powY[0] = point.Y;
    powZ[0] = point.Z;
    for (let p = 1; p <= maxPow; p++) {
      [powX[p], powY[p], powZ[p]] = dblNoT(powX[p - 1], powY[p - 1], powZ[p - 1]);
    }
    // Batch-normalize only the v*(2*t-1) power-of-2 teeth used for table generation so every
    // table-build addition uses mixed affine/Niels addition.
    const usedStride = 2 * t - 1;
    const usedTotal = v * usedStride;
    const uX: bigint[] = new Array(usedTotal);
    const uY: bigint[] = new Array(usedTotal);
    const uZ: bigint[] = new Array(usedTotal);
    for (let k = 0; k < v; k++) {
      const uOff = k * usedStride;
      for (let m = 0; m < t; m++) {
        const pIdx = m * d + k * e;
        uX[uOff + m] = powX[pIdx];
        uY[uOff + m] = powY[pIdx];
        uZ[uOff + m] = powZ[pIdx];
      }
      for (let m = 0; m < t - 1; m++) {
        const pIdx = m * d + k * e + 1;
        uX[uOff + t + m] = powX[pIdx];
        uY[uOff + t + m] = powY[pIdx];
        uZ[uOff + t + m] = powZ[pIdx];
      }
    }
    const uInvZ = FpInvertBatch(Fp, uZ, true);
    const uU: bigint[] = new Array(usedTotal);
    const uV: bigint[] = new Array(usedTotal);
    const uW: bigint[] = new Array(usedTotal);
    const uAx: bigint[] = new Array(usedTotal);
    const uAy: bigint[] = new Array(usedTotal);
    const { d: curveD } = CURVE;
    for (let i = 0; i < usedTotal; i++) {
      const iz = uInvZ[i];
      const x = Fp.mul(uX[i], iz);
      const y = Fp.mul(uY[i], iz);
      uAx[i] = x;
      uAy[i] = y;
      if (isAm1) {
        uU[i] = Fp.add(y, x);
        uV[i] = Fp.sub(y, x);
        uW[i] = Fp.mul(Fp.mul(x, y), d2);
      } else {
        uU[i] = x;
        uV[i] = y;
        uW[i] = Fp.mul(Fp.mul(x, y), curveD);
      }
    }
    const totalPts = v * half;
    const allX: bigint[] = new Array(totalPts);
    const allY: bigint[] = new Array(totalPts);
    const allZ: bigint[] = new Array(totalPts);
    const curT: bigint[] = new Array(half);
    for (let k = 0; k < v; k++) {
      const uOff = k * usedStride;
      const off = k * half;
      const topIdx = uOff + t - 1;
      let bX = uAx[topIdx];
      let bY = uAy[topIdx];
      let bZ = _1n;
      let bT = Fp.mul(bX, bY);
      for (let m = 0; m < t - 1; m++) {
        const sIdx = uOff + m;
        [bX, bY, bZ, bT] = addMixedRaw(bX, bY, bZ, bT, uU[sIdx], uV[sIdx], uW[sIdx], true, true);
      }
      allX[off] = bX;
      allY[off] = bY;
      allZ[off] = bZ;
      curT[0] = bT;
      for (let m = 0; m < t - 1; m++) {
        const twoIdx = uOff + t + m;
        const tU = uU[twoIdx];
        const tV = uV[twoIdx];
        const tW = uW[twoIdx];
        const span = 1 << m;
        const needNextT = m < t - 2;
        for (let j = 0; j < span; j++) {
          const [nx, ny, nz, nt] = addMixedRaw(
            allX[off + j],
            allY[off + j],
            allZ[off + j],
            curT[j],
            tU,
            tV,
            tW,
            false,
            needNextT
          );
          allX[off + j + span] = nx;
          allY[off + j + span] = ny;
          allZ[off + j + span] = nz;
          if (needNextT) curT[j + span] = nt;
        }
      }
    }
    const invZ = FpInvertBatch(Fp, allZ, true);
    const tabU: bigint[] = new Array(totalPts);
    const tabV: bigint[] = new Array(totalPts);
    const tabW: bigint[] = new Array(totalPts);
    for (let i = 0; i < totalPts; i++) {
      const iz = invZ[i];
      const x = Fp.mul(allX[i], iz);
      const y = Fp.mul(allY[i], iz);
      if (isAm1) {
        tabU[i] = Fp.add(y, x);
        tabV[i] = Fp.sub(y, x);
        tabW[i] = Fp.mul(Fp.mul(x, y), d2);
      } else {
        tabU[i] = x;
        tabV[i] = y;
        tabW[i] = Fp.mul(Fp.mul(x, y), curveD);
      }
    }
    const offsetBig = (_1n << BigInt(t * d)) - _1n;
    return { W, blinded, v, t, d, e, half, offsetBig, tabU, tabV, tabW };
  }

  function getEdComb(point: Point, W: number, blinded: boolean): EdCombEntry | undefined {
    let entries = combCache.get(point);
    if (entries && entries.length > 0 && entries[0].W !== W) {
      entries = undefined;
      combCache.delete(point);
    }
    let entry = entries?.find((c) => c.blinded === blinded);
    if (!entry) {
      entry = buildEdComb(point, W, blinded);
      if (!entry) return undefined;
      if (!entries) {
        entries = [];
        combCache.set(point, entries);
      }
      entries.push(entry);
    }
    return entry;
  }

  const _30n = BigInt(30);
  const _MASK30 = BigInt(0x3fffffff);

  // Hamburg signed all-bit-set comb multiply over flat Niels/mixed affine tables:
  // zero digits never occur (no fake accumulator), returns projective extended Point directly
  // without redundant Z-normalization (saving a full Fp.inv on X25519/X448 getPublicKey).
  function edCombMul(entry: EdCombEntry, scalar: bigint, isCT: boolean): Point {
    const { v, t, d, e, half, offsetBig, tabU, tabV, tabW } = entry;
    let n = scalar;
    if (isCT && entry.blinded) {
      if (ctBlindRng === undefined) throw new Error('randomBytes is required for scalar blinding');
      const blind = ctBlindRng(16);
      if (!isBytes(blind) || blind.length !== 16)
        throw new Error('randomBytes returned invalid byte array');
      blind[0] = (blind[0] & 0x3f) | 0x80;
      n = scalar + bytesToNumberBE(blind) * CURVE_ORDER;
    }
    const nAlt = n + CURVE_ORDER;
    n = (n & _1n) === _0n ? nAlt : n;
    const b = (n + offsetBig) >> _1n;
    const chunks = Math.ceil(d / 30);
    const toothWords = new Int32Array(t * chunks);
    for (let m = 0; m < t; m++) {
      let tm = b >> BigInt(m * d);
      const wOff = m * chunks;
      for (let c = 0; c < chunks; c++) {
        toothWords[wOff + c] = Number(tm & _MASK30);
        tm >>= _30n;
      }
    }
    const topOff = (t - 1) * chunks;
    let X = _0n, Y = _1n, Z = _1n, T = _0n;
    for (let i = e - 1; i >= 0; i--) {
      if (i !== e - 1) [X, Y, Z, T] = dblWithT(X, Y, Z);
      for (let k = v - 1; k >= 0; k--) {
        const col = k * e + i;
        if (col >= d) continue;
        const c = (col / 30) | 0;
        const sh = col - c * 30;
        const topSign = (toothWords[topOff + c] >>> sh) & 1;
        const flip = topSign ^ 1;
        let idx = 0;
        for (let m = 0; m < t - 1; m++) {
          idx |= (((toothWords[m * chunks + c] >>> sh) & 1) ^ flip) << m;
        }
        const off = k * half;
        let su: bigint;
        let sv: bigint;
        let sw: bigint;
        if (isCT) {
          su = tabU[off];
          sv = tabV[off];
          sw = tabW[off];
          for (let j = 1; j < half; j++) {
            if (j === idx) {
              su = tabU[off + j];
              sv = tabV[off + j];
              sw = tabW[off + j];
            }
          }
        } else {
          su = tabU[off + idx];
          sv = tabV[off + idx];
          sw = tabW[off + idx];
        }
        const needT = k > 0 || i === 0;
        if (isAm1) {
          const negW = Fp.neg(sw);
          const fu = topSign === 1 ? su : sv;
          const fv = topSign === 1 ? sv : su;
          const fw = topSign === 1 ? sw : negW;
          [X, Y, Z, T] = addMixedRaw(X, Y, Z, T, fu, fv, fw, false, needT);
        } else {
          const negU = Fp.neg(su);
          const negW = Fp.neg(sw);
          const fu = topSign === 1 ? su : negU;
          const fw = topSign === 1 ? sw : negW;
          [X, Y, Z, T] = addMixedRaw(X, Y, Z, T, fu, sv, fw, false, needT);
        }
      }
    }
    return new Point(X, Y, Z, T);
  }

  /** Asserts coordinate is valid: 0 <= n < Fp.ORDER. */
  function acoord(title: string, n: bigint, banZero = false) {
    const min = banZero ? _1n : _0n;
    aInRange('coordinate ' + title, n, min, Fp.ORDER);
    return n;
  }

  function aedpoint(other: unknown) {
    if (!(other instanceof Point)) throw new Error('EdwardsPoint expected');
  }

  // Extended Point works in extended coordinates: (X, Y, Z, T) ∋ (x=X/Z, y=Y/Z, T=xy).
  // https://en.wikipedia.org/wiki/Twisted_Edwards_curve#Extended_coordinates
  class Point implements EdwardsPoint {
    static readonly BASE = new Point(CURVE.Gx, CURVE.Gy, Fp.ONE, Fp.mul(CURVE.Gx, CURVE.Gy));
    static readonly ZERO = new Point(Fp.ZERO, Fp.ONE, Fp.ONE, Fp.ZERO);
    static readonly Fp = Fp;
    static readonly Fn = Fn;

    readonly X: bigint;
    readonly Y: bigint;
    readonly Z: bigint;
    readonly T: bigint;

    constructor(X: bigint, Y: bigint, Z: bigint, T: bigint) {
      this.X = acoord('x', X);
      this.Y = acoord('y', Y);
      this.Z = acoord('z', Z, true);
      this.T = acoord('t', T);
      Object.freeze(this);
    }

    static CURVE(): EdwardsOpts {
      return CURVE;
    }

    /**
     * Create one extended Edwards point from affine coordinates.
     * Does NOT validate that the point is on-curve or torsion-free.
     * Use `.assertValidity()` on adversarial inputs.
     */
    static fromAffine(p: AffinePoint<bigint>): Point {
      if (p instanceof Point) throw new Error('extended point not allowed');
      const { x, y } = p || {};
      acoord('x', x);
      acoord('y', y);
      return new Point(x, y, Fp.ONE, Fp.mul(x, y));
    }

    // Uses algo from RFC8032 5.1.3.
    static fromBytes(bytes: Uint8Array, zip215 = false): Point {
      const len = Fp.BYTES;
      const { a, d } = CURVE;
      bytes = copyBytes(abytes(bytes, len, 'point'));
      abool(zip215, 'zip215');
      const normed = copyBytes(bytes); // copy again, we'll manipulate it
      const lastByte = bytes[len - 1]; // select last byte
      normed[len - 1] = lastByte & ~0x80; // clear last bit
      const y = bytesToNumberLE(normed);

      // zip215=true is good for consensus-critical apps. =false follows RFC8032 / NIST186-5.
      // RFC8032 prohibits >= p, but ZIP215 doesn't
      // zip215=true:  0 <= y < MASK (2^256 for ed25519)
      // zip215=false: 0 <= y < P (2^255-19 for ed25519)
      const max = zip215 ? MASK : Fp.ORDER;
      aInRange('point.y', y, _0n, max);

      // Ed25519: x² = (y²-1)/(dy²+1) mod p. Ed448: x² = (y²-1)/(dy²-1) mod p. Generic case:
      // ax²+y²=1+dx²y² => y²-1=dx²y²-ax² => y²-1=x²(dy²-a) => x²=(y²-1)/(dy²-a)
      const y2 = Fp.sqr(y); // denominator is always non-0 mod p.
      const u = Fp.sub(y2, Fp.ONE); // u = y² - 1
      const v = Fp.sub(Fp.mulN(d, y2), a); // v = d y² - a.
      let { isValid, value: x } = uvRatio(u, v); // √(u/v)
      if (!isValid) throw new RangeError('bad point: invalid y coordinate');
      const isXOdd = isOdd(x); // There are 2 square roots. Use x_0 bit to select proper
      const isLastByteOdd = (lastByte & 0x80) !== 0; // x_0, last bit
      if (!zip215 && Fp.is0(x) && isLastByteOdd)
        // if x=0 and x_0 = 1, fail
        throw new RangeError('bad point: x=0 and x_0=1');
      if (isLastByteOdd !== isXOdd) x = Fp.neg(x); // if x_0 != x mod 2, set x = p-x
      return Point.fromAffine({ x, y: zip215 ? Fp.create(y) : y });
    }

    static fromHex(hex: string, zip215 = false): Point {
      return Point.fromBytes(hexToBytes(hex), zip215);
    }

    get x(): bigint {
      return this.toAffine().x;
    }
    get y(): bigint {
      return this.toAffine().y;
    }

    precompute(windowSize: number = 6, isLazy = true) {
      abool(isLazy, 'isLazy');
      wnaf.setWindowSize(this, windowSize);
      combCache.delete(this);
      if (!isLazy) this.multiply(_2n); // random number
      return this;
    }

    // Useful in fromAffine() - not for fromBytes(), which always created valid points.
    assertValidity(): void {
      const p = this;
      const { a, d } = CURVE;
      // Keep generic Edwards validation fail-closed on the neutral point.
      // Even though ZERO is algebraically valid and can roundtrip through encodings, higher-level
      // callers often reach it only through broken hash/scalar plumbing; rejecting it here avoids
      // silently treating that degenerate state as an ordinary public point.
      if (p.is0()) throw new RangeError('bad point: ZERO'); // TODO: optimize, with vars below?
      // Equation in affine coordinates: ax² + y² = 1 + dx²y²
      // Equation in projective coordinates (X/Z, Y/Z, Z):  (aX² + Y²)Z² = Z⁴ + dX²Y²
      const { X, Y, Z, T } = p;
      const X2 = Fp.sqr(X); // X²
      const Y2 = Fp.sqr(Y); // Y²
      const Z2 = Fp.sqr(Z); // Z²
      const Z4 = Fp.sqr(Z2); // Z⁴
      const aX2 = Fp.mul(X2, a); // aX²
      const left = Fp.mul(Fp.add(aX2, Y2), Z2); // (aX² + Y²)Z²
      const right = Fp.add(Z4, Fp.mul(d, Fp.mul(X2, Y2))); // Z⁴ + dX²Y²
      if (!Fp.eql(left, right)) throw new RangeError('bad point: equation left != right (1)');
      // In Extended coordinates we also have T, which is x*y=T/Z: check X*Y == Z*T
      const XY = Fp.mul(X, Y);
      const ZT = Fp.mul(Z, T);
      if (!Fp.eql(XY, ZT)) throw new RangeError('bad point: equation left != right (2)');
    }

    // Compare one point to another.
    equals(other: Point): boolean {
      aedpoint(other);
      const { X: X1, Y: Y1, Z: Z1 } = this;
      const { X: X2, Y: Y2, Z: Z2 } = other;
      const X1Z2 = Fp.mul(X1, Z2);
      const X2Z1 = Fp.mul(X2, Z1);
      const Y1Z2 = Fp.mul(Y1, Z2);
      const Y2Z1 = Fp.mul(Y2, Z1);
      return Fp.eql(X1Z2, X2Z1) && Fp.eql(Y1Z2, Y2Z1);
    }

    is0(): boolean {
      return this.equals(Point.ZERO);
    }

    negate(): Point {
      // Flips point sign to a negative one (-x, y in affine coords)
      return new Point(Fp.neg(this.X), this.Y, this.Z, Fp.neg(this.T));
    }

    // Fast algo for doubling Extended Point.
    // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#doubling-dbl-2008-hwcd
    // Cost: 4M + 4S + 1*a + 6add + 1*2.
    double(): Point {
      const [X3, Y3, Z3, T3] = dblWithT(this.X, this.Y, this.Z);
      return new Point(X3, Y3, Z3, T3);
    }

    // Fast algo for adding 2 Extended Points.
    // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#addition-add-2008-hwcd
    // Cost: 8M + 1*(2d) for a=-1 (add-2008-hwcd-3); 9M + 1*a + 1*d for generic a.
    add(other: Point) {
      aedpoint(other);
      const [X3, Y3, Z3, T3] = addExtRaw(
        this.X,
        this.Y,
        this.Z,
        this.T,
        other.X,
        other.Y,
        other.Z,
        other.T
      );
      return new Point(X3, Y3, Z3, T3);
    }

    subtract(other: Point): Point {
      // Validate before calling `negate()` so wrong inputs fail with the point guard
      // instead of leaking a foreign `negate()` error.
      aedpoint(other);
      return this.add(other.negate());
    }

    // Constant-time multiplication.
    multiply(scalar: bigint): Point {
      // 1 <= scalar < L
      // Keep the subgroup-scalar contract strict instead of reducing 0 / n to ZERO.
      // In keygen/signing-style callers, those values usually mean broken hash/scalar plumbing,
      // and failing closed is safer than silently producing the identity point.
      if (!Fn.isValidNot0(scalar))
        throw new RangeError('invalid scalar: expected 1 <= sc < curve.n');
      const W = wnaf.getWindowSize(this);
      if (W === 1) {
        if (combCache.has(this)) combCache.delete(this);
      } else if (
        Fn.BITS >= 64 &&
        (CURVE_ORDER & _1n) === _1n &&
        !this.is0() &&
        isPrimeOrderPoint(this)
      ) {
        const entry = getEdComb(this, W, ctBlindRng !== undefined);
        if (entry !== undefined) return edCombMul(entry, scalar, true);
      }
      const { p, f } = wnaf.mulSecret(this, scalar, cofactor, normalize);
      return normalize([p, f])[0];
    }

    // Non-constant-time multiplication. Uses double-and-add algorithm.
    // It's faster, but should only be used when you don't care about
    // an exposed private key e.g. sig verification.
    // Keeps the same subgroup-scalar contract: 0 is allowed for public-scalar callers, but
    // n and larger values are rejected instead of being reduced mod n to the identity point.
    multiplyUnsafe(scalar: bigint): Point {
      // 0 <= scalar < L
      if (!Fn.isValid(scalar)) throw new RangeError('invalid scalar: expected 0 <= sc < curve.n');
      if (scalar === _0n) return Point.ZERO;
      if (this.is0() || scalar === _1n) return this;
      const W = wnaf.getWindowSize(this);
      if (W !== 1) {
        if (Fn.BITS >= 64 && (CURVE_ORDER & _1n) === _1n && isPrimeOrderPoint(this)) {
          let entries = combCache.get(this);
          if (entries && entries.length > 0 && entries[0].W !== W) {
            entries = undefined;
            combCache.delete(this);
          }
          const entry = entries?.[0] ?? getEdComb(this, W, false);
          if (entry !== undefined) return edCombMul(entry, scalar, false);
        }
        return wnaf.mulUnsafe(this, scalar, normalize);
      }
      if (combCache.has(this)) combCache.delete(this);
      if (Fn.BITS >= 32) {
        const W = Fn.BITS >= 384 ? 5 : 4;
        const [X, Y, Z, T] = edWalkUnsafe([this], [scalar], W);
        return new Point(X, Y, Z, T);
      }
      return wnaf.mulUnsafe(this, scalar, normalize);
    }

    // Checks if point is of small order.
    // If you add something to small order point, you will have "dirty"
    // point with torsion component.
    // Clears cofactor and checks if the result is 0.
    isSmallOrder(): boolean {
      return this.clearCofactor().is0();
    }

    // Multiplies point by curve order and checks if the result is 0.
    // Returns `false` is the point is dirty.
    isTorsionFree(): boolean {
      return wnaf.mulUnsafe(this, CURVE.n).is0();
    }

    // Converts Extended point to default (x, y) coordinates.
    // Can accept precomputed Z^-1 - for example, from invertBatch.
    toAffine(invertedZ?: bigint): AffinePoint<bigint> {
      const p = this;
      let iz = invertedZ;
      if (iz != null && typeof iz !== 'bigint')
        throw new TypeError('"invertedZ" expected bigint, got type=' + typeof iz);
      const { X, Y, Z } = p;
      if (iz == null && Z === _1n) return { x: X, y: Y };
      const is0 = p.is0();
      if (iz == null) iz = is0 ? Fp.create(_8n) : (Fp.inv(Z) as bigint);
      const x = Fp.mul(X, iz);
      const y = Fp.mul(Y, iz);
      const zz = Fp.mul(Z, iz);
      if (is0) return { x: Fp.ZERO, y: Fp.ONE };
      if (!Fp.eql(zz, Fp.ONE)) throw new Error('invZ was invalid');
      return { x, y };
    }

    clearCofactor(): Point {
      if (cofactor === _1n) return this;
      // 2.8-3.8x speed-up vs naive
      if (cofactor === _2n) return this.double();
      if (cofactor === _4n) return this.double().double();
      if (cofactor === _8n) return this.double().double().double();
      return this.multiplyUnsafe(cofactor);
    }

    toBytes(): Uint8Array {
      const { x, y } = this.toAffine();
      const bytes = Fp.toBytes(y);
      // Each y has 2 valid points: (x, y), (x,-y).
      // When compressing, it's enough to store y and use the last byte to encode sign of x
      bytes[bytes.length - 1] |= isOdd(x) ? 0x80 : 0;
      return bytes;
    }
    toHex(): string {
      return bytesToHex(this.toBytes());
    }

    toString() {
      return `<Point ${this.is0() ? 'ZERO' : this.toHex()}>`;
    }
  }
  // Keep constructor work cheap: subgroup/generator validation belongs to the caller's curve
  // parameters, and doing the extra checks here adds about 10-15ms to heavy module imports.
  // Callers that construct custom curves are responsible for supplying the correct base point.
  // try {
  //   Point.BASE.assertValidity();
  //   if (!Point.BASE.isTorsionFree()) throw new Error('bad point: not in prime-order subgroup');
  // } catch {
  //   throw new Error('bad curve params: generator point');
  // }
  const normalize = (points: Point[]) => normalizeZ(Point, points);
  const wnaf = new ScalarMultiplier(Point, randomBytes);
  // Enable W=6 wNAF precomputes. Slows down first publicKey computation.
  // Disable for tiny toy curves, with scalar fields < 6 bits.
  if (wnaf.bits >= 6) Point.BASE.precompute(6);
  // Register fast EdDSA verification kernel: Half-GCD halves the doubling chain of
  // [h](R + kA - sB) = 0 into [h](v1*R + v2*A - (v1*s mod n)*B) = 0 with |v1|, |v2| < sqrt(n),
  // evaluated with batch-normalized Niels/mixed tables and skip-T doublings.
  if (Fn.BITS >= 64) {
    ED_FAST_VERIFY.set(Point, (R: EdwardsPoint, A: EdwardsPoint, s: bigint, k: bigint): boolean => {
      if (k === _0n) {
        const SB = Point.BASE.multiplyUnsafe(s);
        return (R as Point).subtract(SB).clearCofactor().is0();
      }
      const { v1, v2 } = halfGcd(k, Fn.ORDER);
      const ws = Fn.create(v1 * s);
      const SB = Point.BASE.multiplyUnsafe(ws);
      const v2neg = v2 < _0n;
      const v2abs = v2neg ? -v2 : v2;
      const pA = v2neg ? (A as Point).negate() : (A as Point);
      const W = Fn.BITS >= 384 ? 5 : 4;
      let [X, Y, Z, T] =
        v2abs === _0n
          ? edWalkUnsafe([R as Point], [v1], W)
          : edWalkUnsafe([R as Point, pA], [v1, v2abs], W);
      // Add -SB = (-SB.X, SB.Y, SB.Z, -SB.T)
      [X, Y, Z] = addExtRaw(X, Y, Z, T, Fp.neg(SB.X), SB.Y, SB.Z, Fp.neg(SB.T));
      // Clear cofactor h using skip-T doublings for common h = 1, 2, 4, 8
      if (cofactor === _2n) [X, Y, Z] = dblNoT(X, Y, Z);
      else if (cofactor === _4n) {
        [X, Y, Z] = dblNoT(X, Y, Z);
        [X, Y, Z] = dblNoT(X, Y, Z);
      } else if (cofactor === _8n) {
        [X, Y, Z] = dblNoT(X, Y, Z);
        [X, Y, Z] = dblNoT(X, Y, Z);
        [X, Y, Z] = dblNoT(X, Y, Z);
      } else if (cofactor !== _1n) {
        return new Point(X, Y, Z, Fp.mul(Fp.mul(X, Y), Fp.inv(Z))).clearCofactor().is0();
      }
      return Fp.is0(X) && Fp.eql(Y, Z);
    });
  }
  Object.freeze(Point.prototype);
  Object.freeze(Point);
  return Point;
}

/**
 * Base class for prime-order points like Ristretto255 and Decaf448.
 * These points eliminate cofactor issues by representing equivalence classes
 * of Edwards curve points. Multiple Edwards representatives can describe the
 * same abstract wrapper element, so wrapper validity is not the same thing as
 * the hidden representative being torsion-free.
 * @param ep - Backing Edwards point.
 * @example
 * Base class for prime-order points like Ristretto255 and Decaf448.
 *
 * ```ts
 * import { ristretto255 } from '@noble/curves/ed25519.js';
 * const point = ristretto255.Point.BASE.multiply(2n);
 * ```
 */
export abstract class PrimeEdwardsPoint<T extends PrimeEdwardsPoint<T>> implements CurvePoint<
  bigint,
  T
> {
  static BASE: PrimeEdwardsPoint<any>;
  static ZERO: PrimeEdwardsPoint<any>;
  static Fp: IField<bigint>;
  static Fn: IField<bigint>;

  protected readonly ep: EdwardsPoint;

  /**
   * Wrap one internal Edwards representative directly.
   * This is not a canonical encoding boundary: alternate Edwards
   * representatives may still describe the same abstract wrapper element.
   */
  constructor(ep: EdwardsPoint) {
    this.ep = ep;
  }

  // Abstract methods that must be implemented by subclasses
  abstract toBytes(): Uint8Array;
  abstract equals(other: T): boolean;

  // Static methods that must be implemented by subclasses
  static fromBytes(_bytes: Uint8Array): any {
    notImplemented();
  }

  static fromHex(_hex: string): any {
    notImplemented();
  }

  get x(): bigint {
    return this.toAffine().x;
  }
  get y(): bigint {
    return this.toAffine().y;
  }

  // Common implementations
  clearCofactor(): T {
    // no-op for the abstract prime-order wrapper group; this is about the
    // wrapper element, not the hidden Edwards representative.
    return this as any;
  }

  assertValidity(): void {
    // Keep wrapper validity at the abstract-group boundary. Canonical decode
    // may choose Edwards representatives that differ by small torsion, so
    // checking `this.ep.isTorsionFree()` here would reject valid wrapper points.
    this.ep.assertValidity();
    if (this.is0()) throw new RangeError('bad point: ZERO');
    // The codec decodes to representatives in 2E. Equality with that representative
    // confirms membership in the quotient group even if the Edwards points differ.
    const Point = this.constructor as typeof PrimeEdwardsPoint;
    let decoded: T;
    try {
      decoded = Point.fromBytes(this.toBytes());
    } catch {
      throw new RangeError('bad point: not in 2E subgroup');
    }
    if (!this.equals(decoded)) throw new RangeError('bad point: not in 2E subgroup');
  }

  /**
   * Return affine coordinates of the current internal Edwards representative.
   * This is a convenience helper, not a canonical Ristretto/Decaf encoding.
   * Equal abstract elements may expose different `x` / `y`; use
   * `toBytes()` / `fromBytes()` for canonical roundtrips.
   */
  toAffine(invertedZ?: bigint): AffinePoint<bigint> {
    return this.ep.toAffine(invertedZ);
  }

  toHex(): string {
    return bytesToHex(this.toBytes());
  }

  toString(): string {
    return this.toHex();
  }

  isTorsionFree(): boolean {
    // Valid Ristretto/Decaf elements have prime order even when their Edwards
    // representatives carry torsion. assertValidity() checks membership.
    return true;
  }

  isSmallOrder(): boolean {
    return this.is0();
  }

  add(other: T): T {
    this.assertSame(other);
    return this.init(this.ep.add(other.ep));
  }

  subtract(other: T): T {
    this.assertSame(other);
    return this.init(this.ep.subtract(other.ep));
  }

  multiply(scalar: bigint): T {
    return this.init(this.ep.multiply(scalar));
  }

  multiplyUnsafe(scalar: bigint): T {
    return this.init(this.ep.multiplyUnsafe(scalar));
  }

  double(): T {
    return this.init(this.ep.double());
  }

  negate(): T {
    return this.init(this.ep.negate());
  }

  precompute(windowSize?: number, isLazy?: boolean): T {
    this.ep.precompute(windowSize, isLazy);
    // Keep the wrapper identity stable like the backing Edwards API instead of
    // allocating a fresh wrapper around the same cached point.
    return this as unknown as T;
  }

  // Helper methods
  abstract is0(): boolean;
  protected abstract assertSame(other: T): void;
  protected abstract init(ep: EdwardsPoint): T;
}

/**
 * Initializes EdDSA signatures over given Edwards curve.
 * @param Point - Edwards point constructor.
 * @param cHash - Hash function.
 * @param eddsaOpts - Optional signature helpers. See {@link EdDSAOpts}.
 * @returns EdDSA helper namespace.
 * @throws If the hash function, options, or derived point operations are invalid. {@link Error}
 * @example
 * Initializes EdDSA signatures over given Edwards curve.
 *
 * ```ts
 * import { eddsa } from '@noble/curves/abstract/edwards.js';
 * import { jubjub } from '@noble/curves/misc.js';
 * import { sha512 } from '@noble/hashes/sha2.js';
 * const sigs = eddsa(jubjub.Point, sha512);
 * const { secretKey, publicKey } = sigs.keygen();
 * const msg = new TextEncoder().encode('hello noble');
 * const sig = sigs.sign(msg, secretKey);
 * const isValid = sigs.verify(sig, msg, publicKey);
 * ```
 */
export function eddsa(Point: EdwardsPointCons, cHash: FHash, eddsaOpts: EdDSAOpts = {}): EdDSA {
  validatePointCons(Point);
  if (typeof cHash !== 'function') throw new Error('"hash" function param is required');
  const hash = cHash as FHash;
  const opts = eddsaOpts as EdDSAOpts;
  validateObject(
    opts,
    {},
    {
      adjustScalarBytes: 'function',
      randomBytes: 'function',
      domain: 'function',
      prehash: 'function',
      zip215: 'boolean',
      mapToCurve: 'function',
      toMontgomery: 'function',
      toMontgomerySecret: 'function',
    }
  );

  const prehash = _getOwnOption(opts, 'prehash');
  const { BASE, Fp, Fn } = Point;
  if (!Fn.isLE) throw new RangeError('eddsa: Fn must be little-endian');
  const outputLen = (hash as FHash & { outputLen?: number }).outputLen;
  const expectedLen = 2 * Fp.BYTES;
  // When hash metadata is available, reject incompatible EdDSA wrappers at construction time
  // instead of deferring the mismatch until the first keygen/sign call.
  if (outputLen !== undefined) {
    asafenumber(outputLen, 'hash.outputLen');
    if (outputLen !== expectedLen)
      throw new Error(`hash.outputLen must be ${expectedLen}, got ${outputLen}`);
  }

  const randomBytes = _getOwnOption(opts, 'randomBytes') ?? wcRandomBytes;
  const toMontgomery = _getOwnOption(opts, 'toMontgomery');
  const toMontgomerySecret = _getOwnOption(opts, 'toMontgomerySecret');
  const adjustScalarBytesOpt = _getOwnOption(opts, 'adjustScalarBytes');
  const adjustScalarBytes =
    adjustScalarBytesOpt === undefined
      ? (bytes: Uint8Array) => bytes as Uint8Array<ArrayBuffer>
      : adjustScalarBytesOpt;
  const domainOpt = _getOwnOption(opts, 'domain');
  const domain =
    domainOpt === undefined
      ? (data: Uint8Array, ctx: Uint8Array, phflag: boolean) => {
          abool(phflag, 'phflag');
          if (ctx.length || phflag) throw new Error('Contexts/pre-hash are not supported');
          return data as Uint8Array<ArrayBuffer>;
        }
      : domainOpt; // NOOP

  // Parse an EdDSA digest as a little-endian integer and reduce it modulo the scalar field order.
  function modN_LE(hash: Uint8Array): bigint {
    return Fn.create(bytesToNumberLE(hash)); // Not Fn.fromBytes: it has length limit
  }

  // Get the hashed private scalar per RFC8032 5.1.5
  function getPrivateScalar(key: Uint8Array) {
    const len = lengths.secretKey;
    abytes(key, lengths.secretKey, 'secretKey');
    // Hash private key with curve's hash function to produce uniformingly random input
    // Check byte lengths: ensure(64, h(ensure(32, key)))
    const hashed = abytes(hash(key), 2 * len, 'hashedSecretKey');
    // Slice before clamping so in-place adjustors don't corrupt the prefix half.
    const head = adjustScalarBytes(hashed.slice(0, len)); // clear first half bits, produce FE
    const prefix = hashed.slice(len, 2 * len); // second half is called key prefix (5.1.6)
    const scalar = modN_LE(head); // The actual private scalar
    return { head, prefix, scalar };
  }

  /** Convenience method that creates public key from scalar. RFC8032 5.1.5
   * Also exposes the derived scalar/prefix tuple and point form reused by sign().
   */
  function getExtendedPublicKey(secretKey: Uint8Array) {
    const { head, prefix, scalar } = getPrivateScalar(secretKey);
    const point = BASE.multiply(scalar); // Point on Edwards curve aka public key
    const pointBytes = point.toBytes() as Uint8Array<ArrayBuffer>;
    return { head, prefix, scalar, point, pointBytes };
  }

  /** Calculates EdDSA pub key. RFC8032 5.1.5. */
  function getPublicKey(secretKey: Uint8Array): Uint8Array<ArrayBuffer> {
    return getExtendedPublicKey(secretKey).pointBytes;
  }

  // Hash domain-separated chunks into a little-endian scalar modulo the group order.
  function hashDomainToScalar(context: Uint8Array = Uint8Array.of(), ...msgs: Uint8Array[]) {
    const msg = concatBytes(...msgs);
    return modN_LE(hash(domain(msg, abytes(context, undefined, 'context'), !!prehash)));
  }

  /** Signs message with secret key. RFC8032 5.1.6 */
  function sign(
    msg: Uint8Array,
    secretKey: Uint8Array,
    options: { context?: Uint8Array } = {}
  ): Uint8Array<ArrayBuffer> {
    validateObject(options as any, {}, {}, 'options');
    // The nonce and challenge must use the same message and context bytes.
    msg = copyBytes(abytes(msg, undefined, 'message'));
    let context = _getOwnOption(options, 'context');
    if (context !== undefined) context = copyBytes(abytes(context, undefined, 'context'));
    if (prehash) msg = prehash(msg); // for ed25519ph etc.
    const { prefix, scalar, pointBytes } = getExtendedPublicKey(secretKey);
    const r = hashDomainToScalar(context, prefix, msg); // r = dom2(F, C) || prefix || PH(M)
    // RFC 8032 5.1.6 allows r mod L = 0, and SUPERCOP ref10 accepts the resulting identity-point
    // signature.
    // We intentionally keep the safe multiply() rejection here so a miswired all-zero hash provider
    // fails loudly instead of silently producing a degenerate signature.
    const R = BASE.multiply(r).toBytes(); // R = rG
    const k = hashDomainToScalar(context, R, pointBytes, msg); // R || A || PH(M)
    const s = Fn.create(r + k * scalar); // S = (r + k * s) mod L
    if (!Fn.isValid(s)) throw new Error('sign failed: invalid s'); // 0 <= s < L
    const rs = concatBytes(R, Fn.toBytes(s));
    return abytes(rs, lengths.signature, 'result');
  }

  // Keep the shared helper strict by default: RFC 8032 / NIST-style wrappers should reject
  // non-canonical encodings unless they explicitly opt into ZIP-215's more permissive decode rules.
  const verifyOpts: { context?: Uint8Array; zip215?: boolean } = {
    zip215: _getOwnOption(opts, 'zip215'),
  };

  /**
   * Verifies EdDSA signature against message and public key. RFC 8032 §§5.1.7 and 5.2.7.
   * A cofactored verification equation is checked.
   */
  function verify(
    sig: Uint8Array,
    msg: Uint8Array,
    publicKey: Uint8Array,
    options = verifyOpts
  ): boolean {
    // Validate before destructuring so explicit null follows the standard options error.
    validateObject(options);
    // Preserve the wrapper-selected default for `{}` / `{ zip215: undefined }`, not just omitted opts.
    const context = _getOwnOption(options, 'context');
    const zip215Option = _getOwnOption(options, 'zip215');
    const zip215 = zip215Option === undefined ? !!verifyOpts.zip215 : zip215Option;
    const len = lengths.signature;
    // R and A must be decoded and hashed from the same byte snapshots.
    sig = copyBytes(abytes(sig, len, 'signature'));
    msg = abytes(msg, undefined, 'message');
    publicKey = copyBytes(abytes(publicKey, lengths.publicKey, 'publicKey'));
    if (zip215 !== undefined) abool(zip215, 'zip215');
    // Context is caller input: validate it (type, and the curve's domain rules such as Ed25519ctx's
    // non-empty / <= 255 bytes) before decoding, so misuse throws even when sig / publicKey are
    // undecodable or small-order and verify would otherwise return false without reaching it.
    domain(
      Uint8Array.of(),
      context === undefined ? Uint8Array.of() : abytes(context, undefined, 'context'),
      !!prehash
    );
    if (prehash) msg = prehash(msg); // for ed25519ph, etc

    const mid = len / 2;
    const r = sig.subarray(0, mid);
    const s = bytesToNumberLE(sig.subarray(mid, len));
    if (!Fn.isValid(s)) return false;
    let A, R;
    try {
      // ZIP-215 is more permissive than RFC 8032 / NIST186-5. Use it only for wrappers that
      // explicitly want consensus-style unreduced encoding acceptance.
      // zip215=true:  0 <= y < MASK (2^256 for ed25519)
      // zip215=false: 0 <= y < P (2^255-19 for ed25519)
      A = Point.fromBytes(publicKey, zip215);
      R = Point.fromBytes(r, zip215);
    } catch (error) {
      return false;
    }
    // RFC 8032 §§5.1.7/5.2.7 and FIPS 186-5 §§7.7.2/7.8.2 only decode A' and check the cofactored
    // verification equation; they do not add a separate low-order-public-key rejection here.
    // Strict mode still rejects small-order A' intentionally for SBS-style non-repudiation and to
    // avoid ambiguous verification outcomes where unusual low-order keys can make distinct
    // key/signature/message combinations verify.
    if (!zip215 && A.isSmallOrder()) return false;

    // ZIP-215 accepts noncanonical / unreduced point encodings, so the challenge hash must use the
    // exact signature/public-key bytes rather than canonicalized re-encodings of the decoded points.
    const k = hashDomainToScalar(context, r, publicKey, msg);
    const fastVerify = ED_FAST_VERIFY.get(Point);
    if (fastVerify !== undefined) return fastVerify(R, A, s, k);
    const SB = BASE.multiplyUnsafe(s);
    const RkA = R.add(A.multiplyUnsafe(k));
    // Check the cofactored verification equation via the curve cofactor h.
    // [h][S]B = [h]R + [h][k]A'
    return RkA.subtract(SB).clearCofactor().is0();
  }

  const _size = Fp.BYTES; // 32 for ed25519, 57 for ed448
  const lengths = {
    secretKey: _size,
    publicKey: _size,
    signature: 2 * _size,
    seed: _size,
  };
  function randomSecretKey(seed?: Uint8Array): Uint8Array<ArrayBuffer> {
    seed = seed === undefined ? randomBytes(lengths.seed) : seed;
    return abytes(seed, lengths.seed, 'seed') as Uint8Array<ArrayBuffer>;
  }

  function isValidSecretKey(key: Uint8Array): boolean {
    return isBytes(key) && key.length === lengths.secretKey;
  }

  function isValidPublicKey(key: Uint8Array, zip215?: boolean): boolean {
    // Misuse throws; only keys that fail validation return false.
    if (zip215 !== undefined) abool(zip215, 'zip215');
    try {
      // Preserve the wrapper-selected default for omitted / `undefined` ZIP-215 flags here too.
      return !!Point.fromBytes(key, zip215 === undefined ? verifyOpts.zip215 : zip215);
    } catch (error) {
      return false;
    }
  }

  const utils = {
    getExtendedPublicKey,
    randomSecretKey,
    isValidSecretKey,
    isValidPublicKey,
    /** Converts an Edwards public key to a companion Montgomery public key. */
    toMontgomery(publicKey: Uint8Array): Uint8Array<ArrayBuffer> {
      if (toMontgomery === undefined)
        throw new Error('Montgomery conversion is not supported for this curve');
      return toMontgomery(Point.fromBytes(publicKey));
    },
    toMontgomerySecret(secretKey: Uint8Array): Uint8Array<ArrayBuffer> {
      if (toMontgomerySecret === undefined)
        throw new Error('Montgomery conversion is not supported for this curve');
      return toMontgomerySecret(secretKey);
    },
  };
  Object.freeze(lengths);
  Object.freeze(utils);

  return Object.freeze({
    keygen: createKeygen(randomSecretKey, getPublicKey),
    getPublicKey,
    sign,
    verify,
    utils,
    Point,
    lengths,
  }) satisfies Signer;
}
