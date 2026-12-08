import { sha256 } from '@noble/hashes/sha2.js';
import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, notDeepEqual, throws } from 'node:assert';
import * as mod from '../src/abstract/modular.ts';
import { createOPRF } from '../src/abstract/oprf.ts';
import { ristretto255, ristretto255_oprf } from '../src/ed25519.ts';
import { decaf448, decaf448_oprf } from '../src/ed448.ts';
import { p256, p256_hasher, p256_oprf, p384_oprf, p521_oprf } from '../src/nist.ts';
import { asciiToBytes, numberToBytesBE, numberToBytesLE } from '../src/utils.ts';
import { deepHexToBytes, jsonGZ } from './utils.ts';

const BufferRNG = (lst) => {
  return (len) => {
    const res = lst.shift();
    if (!res) throw new Error('RNG empty');
    if (res.length !== len) throw new Error(`RNG wrong length ${len} (expected ${res.length})`);
    return res;
  };
};

const MockScalar = (Fn, bytes) => {
  const n = Fn.fromBytes(bytes);
  return (Fn.isLE ? numberToBytesLE : numberToBytesBE)(n - 1n, mod.getMinHashLength(Fn.ORDER));
};

const SUITES = {
  'P256-SHA256': p256_oprf,
  'P384-SHA384': p384_oprf,
  'P521-SHA512': p521_oprf,
  'ristretto255-SHA512': ristretto255_oprf,
  'decaf448-SHAKE256': decaf448_oprf,
};

it('P-256 OPRF accepts only compressed wire elements', () => {
  const { secretKey } = p256_oprf.oprf.generateKeyPair();
  const { blinded } = p256_oprf.oprf.blind(Uint8Array.of(1, 2, 3));
  const point = p256.Point.fromBytes(blinded);
  eql(p256_oprf.oprf.blindEvaluate(secretKey, blinded).length, blinded.length);
  throws(() => p256_oprf.oprf.blindEvaluate(secretKey, point.toBytes(false)), RangeError);
});

function testExample(name, oprf) {
  describe(name, () => {
    it('OPRF, VOPRF, and POPRF modes', () => {
      // 1. SETUP (Server-side)
      // The server generates a key pair. The client does not need to know anything.
      let serverKeys = oprf.oprf.generateKeyPair();

      // 2. BLIND (Client-side)
      // The client takes its private input and "blinds" it.
      let clientInput = asciiToBytes('my super secret password');
      let { blind, blinded } = oprf.oprf.blind(clientInput);
      // The client MUST store the `blind` scalar locally for the final step.

      // 3. EVALUATE (Server-side)
      // The client sends the `blinded` element to the server.
      // The server evaluates it with its secret key.
      let evaluated = oprf.oprf.blindEvaluate(serverKeys.secretKey, blinded);

      // 4. FINALIZE (Client-side)
      // The server sends the `evaluated` element back to the client.
      // The client uses its stored `blind` scalar to "unblind" the result and get the final output.
      let clientOutput = oprf.oprf.finalize(clientInput, blind, evaluated);

      // VERIFICATION (For testing)
      // The non-interactive `evaluate` function should produce the same output.
      let expectedOutput = oprf.oprf.evaluate(serverKeys.secretKey, clientInput);
      eql(clientOutput, expectedOutput, 'OPRF mode');

      // 1. SETUP
      // Server generates a key pair.
      serverKeys = oprf.voprf.generateKeyPair();
      // For VOPRF, the client must know the server's public key.
      const clientsKnownPublicKey = serverKeys.publicKey;

      // 2. BLIND (Client-side)
      clientInput = asciiToBytes('another secret input');
      ({ blind, blinded } = oprf.voprf.blind(clientInput));

      // 3. EVALUATE (Server-side)
      // The client sends `blinded` to the server.
      // The server evaluates it and also generates a proof of correct key usage.
      const { evaluated: vEvaluated, proof } = oprf.voprf.blindEvaluate(
        serverKeys.secretKey,
        serverKeys.publicKey,
        blinded
      );

      // 4. FINALIZE (Client-side)
      // The server sends `evaluated` and `proof` back to the client.
      // The client's finalize function will internally verify the proof before unblinding.
      clientOutput = oprf.voprf.finalize(
        clientInput,
        blind,
        vEvaluated,
        blinded, // Client needs the original blinded element for verification
        clientsKnownPublicKey, // Client uses the known public key for verification
        proof
      );

      // VERIFICATION
      expectedOutput = oprf.voprf.evaluate(serverKeys.secretKey, clientInput);
      eql(clientOutput, expectedOutput, 'VOPRF mode');

      // NEGATIVE TEST: Ensure it fails with a bad proof or wrong public key.
      const badProof = new Uint8Array(proof.length).fill(1);
      throws(() =>
        oprf.voprf.finalize(
          clientInput,
          blind,
          vEvaluated,
          blinded,
          clientsKnownPublicKey,
          badProof
        )
      );
      const otherKeys = oprf.voprf.generateKeyPair();
      throws(() =>
        oprf.voprf.finalize(clientInput, blind, vEvaluated, blinded, otherKeys.publicKey, proof)
      );

      // The key difference: The protocol is initialized with a public `info` string.
      const info = asciiToBytes('example.com login v2');
      const poprf = oprf.poprf(info); // This returns the API for this specific domain.

      // 1. SETUP
      serverKeys = poprf.generateKeyPair();
      const poprfPublicKey = serverKeys.publicKey;

      // 2. BLIND (Client-side)
      clientInput = asciiToBytes('a password for a specific domain');
      // The client's blind function also needs the server's public key for POPRF.
      const {
        blind: pBlind,
        blinded: pBlinded,
        tweakedKey,
      } = poprf.blind(clientInput, poprfPublicKey);
      // The client must store `blind` and `tweakedKey` for the final step.

      // 3. EVALUATE (Server-side)
      // The server already knows the `info` string because its `poprf` instance was created with it.
      const { evaluated: pEvaluated, proof: pProof } = poprf.blindEvaluate(
        serverKeys.secretKey,
        pBlinded
      );

      // 4. FINALIZE (Client-side)
      // The server sends `evaluated` and `proof` back.
      clientOutput = poprf.finalize(
        clientInput,
        pBlind,
        pEvaluated,
        pBlinded,
        pProof,
        tweakedKey // The client uses its stored tweakedKey for verification.
      );

      // VERIFICATION
      expectedOutput = poprf.evaluate(serverKeys.secretKey, clientInput);
      eql(clientOutput, expectedOutput, 'POPRF mode');

      // NEGATIVE TEST: Show that a different domain (`info`) produces a different output.
      const differentInfo = asciiToBytes('example.com password-reset');
      const poprfForReset = oprf.poprf(differentInfo);
      const outputForReset = poprfForReset.evaluate(serverKeys.secretKey, clientInput);
      notDeepEqual(
        clientOutput,
        outputForReset,
        'Different domains MUST produce different outputs'
      );
    });
  });
}

describe('RFC-9497 (OPRF)', () => {
  it('createOPRF rejects opts without a usable Point constructor', () => {
    throws(() =>
      createOPRF({
        name: 'P256-SHA256',
        Point: { Fn: p256_oprf.__tests.Point.Fn } as any,
        hash: sha256,
        hashToGroup: (() => {
          throw new Error('hashToGroup should not run');
        }) as any,
        hashToScalar: () => 1n,
      })
    );
  });
  it('createOPRF snapshots hash-to-group and hash-to-scalar callbacks', () => {
    const opts = {
      name: 'P256-SHA256',
      Point: p256.Point,
      hash: sha256,
      hashToGroup: p256_hasher.hashToCurve,
      hashToScalar: p256_hasher.hashToScalar,
    };
    const suite = createOPRF(opts);
    const seed = new Uint8Array(32).fill(7);
    const info = Uint8Array.of(1, 2);
    const input = Uint8Array.of(3, 4);
    const secretKey = p256.Point.Fn.toBytes(1n);
    const keys = suite.oprf.deriveKeyPair(seed, info);
    const output = suite.oprf.evaluate(secretKey, input);

    opts.hashToGroup = () => {
      throw new Error('mutated hashToGroup used');
    };
    opts.hashToScalar = () => {
      throw new Error('mutated hashToScalar used');
    };
    eql(suite.oprf.deriveKeyPair(seed, info), keys, 'scalar callback remains unchanged');
    eql(suite.oprf.evaluate(secretKey, input), output, 'group callback remains unchanged');
  });

  describe('Examples', () => {
    for (const [name, suite] of Object.entries(SUITES)) {
      testExample(name, suite);
    }
  });

  describe('contracts', () => {
    it('POPRF secret inversion matches field inversion', () => {
      for (const suite of Object.values(SUITES)) {
        const { Fn, invertSecret } = suite.__tests;
        for (const value of [1n, 2n, 3n, Fn.ORDER - 1n]) eql(invertSecret(value), Fn.inv(value));
      }
    });

    it('client finalize never inverts the blind with Fn.inv', () => {
      // The blind is the client's per-session secret: unblinding must use invertSecret (Fermat),
      // not Fn.inv's input-dependent Euclidean loop. A suite whose Fn.inv throws must still
      // finalize in all three modes, with the same outputs as the stock suite.
      const Fn = Object.create(p256.Point.Fn, {
        inv: {
          value: () => {
            throw new Error('Fn.inv must not be used on the secret blind');
          },
        },
      });
      class Point extends p256.Point {
        static Fn = Fn;
        // Points still come out of p256.Point's statics (fromBytes, BASE, ZERO).
        static [Symbol.hasInstance](item) {
          return item instanceof p256.Point;
        }
      }
      const suite = createOPRF({
        name: 'P256-SHA256',
        Point,
        hash: sha256,
        hashToGroup: p256_hasher.hashToCurve,
        hashToScalar: p256_hasher.hashToScalar,
      });
      const ref = p256_oprf;
      const input = asciiToBytes('input');
      const info = asciiToBytes('info');
      const { secretKey, publicKey } = ref.oprf.generateKeyPair();
      // OPRF
      const o = ref.oprf.blind(input);
      const oEval = ref.oprf.blindEvaluate(secretKey, o.blinded);
      eql(suite.oprf.finalize(input, o.blind, oEval), ref.oprf.finalize(input, o.blind, oEval));
      // VOPRF
      const v = ref.voprf.blind(input);
      const vEval = ref.voprf.blindEvaluate(secretKey, publicKey, v.blinded);
      eql(
        suite.voprf.finalize(input, v.blind, vEval.evaluated, v.blinded, publicKey, vEval.proof),
        ref.voprf.finalize(input, v.blind, vEval.evaluated, v.blinded, publicKey, vEval.proof)
      );
      // POPRF
      const p = ref.poprf(info).blind(input, publicKey);
      const pEval = ref.poprf(info).blindEvaluate(secretKey, p.blinded);
      eql(
        suite
          .poprf(info)
          .finalize(input, p.blind, pEval.evaluated, p.blinded, pEval.proof, p.tweakedKey),
        ref
          .poprf(info)
          .finalize(input, p.blind, pEval.evaluated, p.blinded, pEval.proof, p.tweakedKey)
      );
    });

    it('deriveKeyPair, element, length, and closure edge cases', () => {
      for (const suite of Object.values(SUITES)) {
        throws(() => suite.oprf.deriveKeyPair(new Uint8Array(31), new Uint8Array()));
        throws(() => suite.oprf.deriveKeyPair(new Uint8Array(33), new Uint8Array()));
      }

      const identitySuites = [
        { oprf: ristretto255_oprf, zero: ristretto255.Point.ZERO.toBytes() },
        { oprf: decaf448_oprf, zero: decaf448.Point.ZERO.toBytes() },
      ];
      const identityInput = asciiToBytes('input');
      for (const { oprf, zero } of identitySuites) {
        const keys = oprf.oprf.generateKeyPair();
        throws(() => oprf.oprf.blindEvaluate(keys.secretKey, zero));
        const { blind } = oprf.oprf.blind(identityInput);
        throws(() => oprf.oprf.finalize(identityInput, blind, zero));
      }

      const input = new Uint8Array(65535);
      const info = new Uint8Array(65535);
      const seed = new Uint8Array(32);
      for (const suite of Object.values(SUITES)) {
        eql(suite.oprf.blind(input).blind.length, suite.__tests.Fn.BYTES);
        eql(suite.oprf.deriveKeyPair(seed, info).secretKey.length, suite.__tests.Fn.BYTES);
        throws(() => suite.oprf.blind(new Uint8Array(65536)));
        throws(() => suite.oprf.deriveKeyPair(seed, new Uint8Array(65536)));
      }

      const keys = p256_oprf.oprf.generateKeyPair(new Uint8Array(32).fill(7));
      const rng = () => new Uint8Array(48).fill(1);
      const p = p256_oprf.poprf(new Uint8Array([9]));
      const blind = p.blind(new Uint8Array([1]), keys.publicKey, rng);
      const ev = p.blindEvaluate(keys.secretKey, blind.blinded, rng);
      const overflowInput = new Uint8Array(65536);
      const err = /"input" expected Uint8Array of length <= 65535, got length=65536/;
      throws(() => p.evaluate(keys.secretKey, overflowInput), err);
      throws(
        () =>
          p.finalize(
            overflowInput,
            blind.blind,
            ev.evaluated,
            blind.blinded,
            ev.proof,
            blind.tweakedKey
          ),
        err
      );

      const dleqInput = asciiToBytes('dleq rejection input');
      for (const suite of [p256_oprf, ristretto255_oprf]) {
        const keys = suite.voprf.generateKeyPair();
        const N = 3;
        const blinds = Array.from({ length: N }, () => suite.voprf.blind(dleqInput));
        const { evaluated, proof } = suite.voprf.blindEvaluateBatch(
          keys.secretKey,
          keys.publicKey,
          blinds.map((b) => b.blinded)
        );
        const items = blinds.map((b, i) => ({
          input: dleqInput,
          blind: b.blind,
          evaluated: evaluated[i],
          blinded: b.blinded,
        }));
        // batch outputs must match the non-interactive evaluation for every item
        const outputs = suite.voprf.finalizeBatch(items, keys.publicKey, proof);
        const direct = suite.voprf.evaluate(keys.secretKey, dleqInput);
        for (const o of outputs) eql(o, direct, 'voprf batch matches evaluate');
        // rotating evaluated elements between items keeps every point valid but must fail the proof
        const rotated = items.map((it, j) => ({ ...it, evaluated: evaluated[(j + 1) % N] }));
        throws(
          () => suite.voprf.finalizeBatch(rotated, keys.publicKey, proof),
          /proof verification failed/
        );
        // truncated proof, non-canonical proof scalars (>= order), and c=s=0 must all reject
        throws(() => suite.voprf.finalizeBatch(items, keys.publicKey, proof.slice(1)));
        throws(() =>
          suite.voprf.finalizeBatch(items, keys.publicKey, new Uint8Array(proof.length).fill(0xff))
        );
        // c=s=0 fails closed on every suite, but the error differs: weierstrass throws while
        // serializing the identity t2 = 0*G + 0*B for the challenge transcript, ristretto
        // encodes identity fine and reaches the challenge mismatch.
        throws(() =>
          suite.voprf.finalizeBatch(items, keys.publicKey, new Uint8Array(proof.length))
        );

        const pop = suite.poprf(asciiToBytes('batch info'));
        const pkeys = pop.generateKeyPair();
        const pblinds = Array.from({ length: N }, () => pop.blind(dleqInput, pkeys.publicKey));
        const pev = pop.blindEvaluateBatch(
          pkeys.secretKey,
          pblinds.map((b) => b.blinded)
        );
        const pitems = pblinds.map((b, i) => ({
          input: dleqInput,
          blind: b.blind,
          evaluated: pev.evaluated[i],
          blinded: b.blinded,
        }));
        const pouts = pop.finalizeBatch(pitems, pev.proof, pblinds[0].tweakedKey);
        const pdirect = pop.evaluate(pkeys.secretKey, dleqInput);
        for (const o of pouts) eql(o, pdirect, 'poprf batch matches evaluate');
        // a tweakedKey from a different info domain must fail proof verification
        const otherTweaked = suite
          .poprf(asciiToBytes('other info'))
          .blind(dleqInput, pkeys.publicKey).tweakedKey;
        throws(
          () => pop.finalizeBatch(pitems, pev.proof, otherTweaked),
          /proof verification failed/
        );
      }

      const mutableInfo = Uint8Array.of(1, 2, 3);
      const expected = p256_oprf.poprf(Uint8Array.of(1, 2, 3));
      const actual = p256_oprf.poprf(mutableInfo);
      const closureKeys = expected.deriveKeyPair(new Uint8Array(32).fill(7), new Uint8Array());
      mutableInfo[0] = 9;
      const closureInput = asciiToBytes('input');
      eql(
        actual.evaluate(closureKeys.secretKey, closureInput),
        expected.evaluate(closureKeys.secretKey, closureInput),
        'POPRF info copy'
      );
    });

    it('rejects all-zero server secret keys in OPRF, VOPRF, and POPRF', () => {
      const input = asciiToBytes('input');
      const info = asciiToBytes('info');
      for (const suite of Object.values(SUITES)) {
        const zeroKey = new Uint8Array(suite.__tests.Fn.BYTES);
        const { publicKey } = suite.oprf.generateKeyPair();
        const oBlind = suite.oprf.blind(input);
        const vBlind = suite.voprf.blind(input);
        const pop = suite.poprf(info);
        const pBlind = pop.blind(input, publicKey);

        throws(() => suite.oprf.evaluate(zeroKey, input), RangeError);
        throws(() => suite.oprf.blindEvaluate(zeroKey, oBlind.blinded), RangeError);
        throws(() => suite.voprf.evaluate(zeroKey, input), RangeError);
        throws(() => suite.voprf.blindEvaluate(zeroKey, publicKey, vBlind.blinded), RangeError);
        throws(
          () => suite.voprf.blindEvaluateBatch(zeroKey, publicKey, [vBlind.blinded]),
          RangeError
        );
        throws(() => pop.evaluate(zeroKey, input), RangeError);
        throws(() => pop.blindEvaluate(zeroKey, pBlind.blinded), RangeError);
        throws(() => pop.blindEvaluateBatch(zeroKey, [pBlind.blinded]), RangeError);
      }
    });
  });

  for (const suite of Object.keys(SUITES)) {
    it(suite, () => {
      if (!SUITES[suite]) throw new Error('missing');
      // Parsed from RFC 9497 Appendix A by the vectors repo (scripts/rfc/rfc9497.js).
      const vectors = deepHexToBytes(
        jsonGZ('./vectors/acvp-vectors/rfc/9497-oprf/vectors.json.gz')
      );
      const { modes } = vectors.find((v) => v.suite === suite);
      const prf = SUITES[suite];
      const Fn = prf.__tests.Fn;
      const mockRng = (lst) => BufferRNG(lst.map((i) => MockScalar(Fn, i)));

      for (const mode of modes) {
        const name = mode.mode.split(' ')[0].toLowerCase();
        const OPRF = prf[name];
        const seed = mode.common.Seed;
        const keyInfo = mode.common.KeyInfo;

        for (const t of mode.tests) {
          const Proof = t.data.Proof ? t.data.Proof : undefined;
          const ProofRandomScalar = t.data.ProofRandomScalar ? t.data.ProofRandomScalar : undefined;
          const items = [];
          for (let i = 0; i < t.data.Input.length; i++) {
            let cur = {};
            for (const k in t.data) {
              const v = t.data[k];
              if (!Array.isArray(v)) continue;
              if (v.length !== t.data.Input.length) throw new Error('arr length mismatch');
              const k2 = {
                Input: 'input',
                Blind: 'blind',
                BlindedElement: 'blinded',
                EvaluationElement: 'evaluated',
                Output: 'output',
              }[k];
              if (!k2) throw new Error('no field: ' + k);
              cur[k2] = v[i];
            }
            items.push(cur);
          }
          const finalizeItems = items.map((i) => ({
            input: i.input,
            blind: i.blind,
            evaluated: i.evaluated,
            blinded: i.blinded,
          }));

          if (name === 'oprf' || name === 'voprf') {
            const keys = OPRF.deriveKeyPair(seed, keyInfo);
            eql(keys.secretKey, mode.common.skSm);
            if (mode.common.pkSm) eql(keys.publicKey, mode.common.pkSm);

            for (let i = 0; i < t.data.Input.length; i++) {
              const b = OPRF.blind(items[i].input, mockRng([items[i].blind]));
              eql(b.blind, items[i].blind);
              eql(b.blinded, items[i].blinded);
            }
            if (name === 'oprf') {
              const ev = OPRF.blindEvaluate(keys.secretKey, items[0].blinded);
              eql(ev, items[0].evaluated);
              const input = items[0].input;
              eql(OPRF.finalize(input, items[0].blind, ev), items[0].output);
              eql(OPRF.evaluate(keys.secretKey, input), items[0].output);
            }
            if (name === 'voprf') {
              for (let i = 0; i < t.data.Input.length; i++) {
                const b = OPRF.blind(items[i].input, mockRng([items[i].blind]));
                eql(b.blind, items[i].blind);
                eql(b.blinded, items[i].blinded);
              }
              if (t.data.Input.length === 1) {
                const { evaluated, proof } = OPRF.blindEvaluate(
                  keys.secretKey,
                  keys.publicKey,
                  items[0].blinded,
                  mockRng([ProofRandomScalar])
                );
                eql(evaluated, items[0].evaluated);
                eql(proof, Proof);
                eql(
                  OPRF.finalize(
                    items[0].input,
                    items[0].blind,
                    items[0].evaluated,
                    items[0].blinded,
                    keys.publicKey,
                    Proof
                  ),
                  items[0].output
                );
              }
              // Batch works for size=1 too!
              const { evaluated, proof } = OPRF.blindEvaluateBatch(
                keys.secretKey,
                keys.publicKey,
                items.map((i) => i.blinded),
                mockRng([ProofRandomScalar])
              );
              eql(
                evaluated,
                items.map((i) => i.evaluated)
              );
              eql(proof, Proof);
              eql(
                OPRF.finalizeBatch(finalizeItems, keys.publicKey, Proof),
                items.map((i) => i.output)
              );
              for (let i = 0; i < t.data.Input.length; i++) {
                eql(OPRF.evaluate(keys.secretKey, items[i].input), items[i].output);
              }
            }
          }
          if (name === 'poprf') {
            const POPRF = OPRF(t.data.Info);
            const keys = POPRF.deriveKeyPair(seed, keyInfo);

            for (let i = 0; i < t.data.Input.length; i++) {
              const b = POPRF.blind(items[i].input, keys.publicKey, mockRng([items[i].blind]));
              eql(b.blind, items[i].blind);
              eql(b.blinded, items[i].blinded);
            }
            if (t.data.Input.length === 1) {
              const { evaluated, proof } = POPRF.blindEvaluate(
                keys.secretKey,
                items[0].blinded,
                mockRng([ProofRandomScalar])
              );
              eql(evaluated, items[0].evaluated);
              eql(proof, Proof);

              const b = POPRF.blind(items[0].input, keys.publicKey, mockRng([items[0].blind]));
              eql(
                POPRF.finalize(
                  items[0].input,
                  items[0].blind,
                  items[0].evaluated,
                  items[0].blinded,
                  Proof,
                  b.tweakedKey
                ),
                items[0].output
              );
            }
            // Batch works for size=1 too!
            const { evaluated, proof } = POPRF.blindEvaluateBatch(
              keys.secretKey,
              items.map((i) => i.blinded),
              mockRng([ProofRandomScalar])
            );
            eql(
              evaluated,
              items.map((i) => i.evaluated)
            );
            eql(proof, Proof);
            const b = POPRF.blind(items[0].input, keys.publicKey, mockRng([items[0].blind]));
            eql(
              POPRF.finalizeBatch(finalizeItems, Proof, b.tweakedKey),
              items.map((i) => i.output)
            );
            for (let i = 0; i < t.data.Input.length; i++) {
              eql(POPRF.evaluate(keys.secretKey, items[i].input), items[i].output);
            }
          }
        }
      }
    });
  }
});

it.runWhen(import.meta.url);
