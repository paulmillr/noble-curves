import {
  ScalarMultiplier as _ScalarMultiplier,
  createCurveFields as _createCurveFields,
  mulAddUnsafe as _mulAddUnsafe,
  normalizeZ as _normalizeZ,
  pippenger as _pippenger,
  interleavedMSMUnsafe as _interleavedMSMUnsafe,
} from '../src/abstract/curve.ts';
import { bls12_381 } from '../src/bls12-381.ts';
import { bn254 } from '../src/bn254.ts';
import { edwards as _edwards } from '../src/abstract/edwards.ts';
import { weierstrass as _weierstrass } from '../src/abstract/weierstrass.ts';
import { ed25519, ed25519ctx, ed25519ph, ristretto255 } from '../src/ed25519.ts';
import { decaf448, ed448, ed448ph } from '../src/ed448.ts';
import {
  babyjubjub,
  brainpoolP256r1,
  brainpoolP384r1,
  brainpoolP512r1,
  jubjub,
} from '../src/misc.ts';
import { p256 as secp256r1, p384 as secp384r1, p521 as secp521r1 } from '../src/nist.ts';
import { secp256k1 } from '../src/secp256k1.ts';
import { miscCurves, secp192r1, secp224r1 } from './_more-curves.helpers.ts';
import { bytesToHex as hex, hexToBytes, invert, mod } from './utils.helpers.ts';

// RFC 8032 5.1: ed25519ctx needs a non-empty context; generic sign/verify tests pass none.
const ed25519ctxOpts = { context: Uint8Array.of(1) };
const ed25519ctxWithCtx = {
  ...ed25519ctx,
  sign: (msg, secretKey, opts) => ed25519ctx.sign(msg, secretKey, { ...ed25519ctxOpts, ...opts }),
  verify: (sig, msg, publicKey, opts) =>
    ed25519ctx.verify(sig, msg, publicKey, { ...ed25519ctxOpts, ...opts }),
};

// prettier-ignore
export const CURVES = {
  secp192r1,
  secp224r1,
  secp256r1,
  secp384r1,
  secp521r1,
  secp256k1,
  ed25519,
  ed25519ctx: ed25519ctxWithCtx,
  ed25519ph,
  ed448,
  ed448ph,
  jubjub,
  babyjubjub,
  brainpoolP256r1,
  brainpoolP384r1,
  brainpoolP512r1,
  bls12_381_G1: bls12_381.G1,
  bls12_381_G2: bls12_381.G2,
  bn254_G1: bn254.G1,
  bn254_G2: bn254.G2,
  ristretto: { ...ed25519, Point: ristretto255.Point },
  decaf: { ...ed448, Point: decaf448.Point },
};
Object.assign(CURVES, miscCurves);

export function getOtherCurve(currCurveName) {
  return currCurveName === 'secp256k1' ? secp256r1 : secp256k1;
}

export const createCurveFields = _createCurveFields;
export const edwards = _edwards;
export const weierstrass = _weierstrass;
export const pippenger = _pippenger;
export const interleavedMSMUnsafe = _interleavedMSMUnsafe;
export const mulAddUnsafe = _mulAddUnsafe;
export const normalizeZ = _normalizeZ;
export const ScalarMultiplier = _ScalarMultiplier;
export { hex, hexToBytes, invert, mod };
