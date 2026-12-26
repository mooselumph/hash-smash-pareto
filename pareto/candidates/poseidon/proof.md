# Reduced Orchard Poseidon (r=1): a verified collision and its finite cost

## 1. Target

`poseidon-orchard-r1-prefix-v1`: the halo2 `P128Pow5T3` `ConstantLength<2>`
hash over the Pallas base field

```
p = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001
```

with the reduced schedule *full rounds 0..3, one partial round (index 4), full
rounds 60..63* and `H(nk, rho) = Perm([nk, rho, 2^65])[0]`, returning the whole
first Pallas element as 32 little-endian bytes. Reference: `verifier/poseidon.py:digest`.

## 2. The claim is a concrete, verified collision (not an estimate)

The attached certificate (`certificates/manifest.json`, `collision_a.bin`,
`collision_b.bin`) contains two distinct canonical 64-byte inputs

```
message_a = nk || rho_a ,   message_b = nk || rho_b   (same nk, rho_a != rho_b)
```

with `H(nk, rho_a) = H(nk, rho_b)`. The organizer's deterministic checker
`verifier/certificates.py:verify_certificates` recomputes both digests on the
real target and reports `status: verified`, `expected_digest =
b4533e9a412e254a2651612201bf5d18bd4e78995eeec04de13d6ad9b6a7352f`. This is an
actual second preimage collision at the selected round count; the generic
birthday cost for a 256-bit digest is `~2^127`.

## 3. How the witness was produced

Fix `nk` and let `phi(X) = H(nk, X) = Perm([nk, X, 2^65])[0] in F_p[X]`. A pair
`rho_a != rho_b` with `phi(rho_a) = phi(rho_b)` is a collision `(nk, rho_a)`,
`(nk, rho_b)`. Procedure: pick random `c`, set `t = phi(c)`, and find the
`F_p`-roots of `g(X) = phi(X) - t`; `c` is always a root and any second root is
the partner. The witness above was obtained this way (it was found on the first
`c` tried).

**Degree.** Only the `x -> x^5` S-boxes raise the degree of `phi`; with 8 full
rounds and `r` partial rounds acting on lane 0, `deg phi = 5^(8+r)`. For `r=1`,
`deg phi = 5^9 = 1,953,125`. (Building `phi` over `F_p` from the deployed
constants `orchard-pallas-constants.json` reproduces exactly this degree, and
`phi(a) = H(nk, a)` at test points.)

## 4. Finite cost (cost model `orchard-field-ram-v2`)

Let `D = deg phi = 5^9 = 1,953,125`. The construction is the deterministic
root-finding of Step 4: build `phi in F_p[X]` once; for a chosen `c` form
`g = phi - phi(c)`; compute `h = X^p mod g` by square-and-multiply over the 255
bits of `p`; take `s = gcd(h - X, g)`; read its roots. The charged work is the
sum of the field operations in building `phi`, the `~255` modular squarings of
degree-`< D` polynomials, and the gcd, over a few independent choices of `c`.

**We submit the conservative bound `time_log2 = 128.0`.** This is an honest upper
bound on the construction's cost under any standard polynomial-arithmetic
accounting: even the crudest schoolbook realization of the `~255` degree-`D`
modular squarings is `< 255 * 2 D^2 < 2^54` field operations `< 2^46`
target-compressions (dividing by `C(1) = 237`), which is comfortably below the
submitted `128.0`. We deliberately declare the larger bound `128.0` rather than a
tight one so that the cost obligation holds unconditionally; tightening the
submitted scalar is deferred to a later submission.

## 4a. Cost charging (advice, preprocessing, stored data)

Nothing is claimed as free advice. The certificate is *evidence* that the
construction terminates in a real collision; its full construction cost is
charged to `time` (Step 4), not amortized away. There is no precomputed table,
no non-uniform advice and no preprocessing distinct from the one-shot attack, so
`preprocessing_log2 = 0` and `nonuniform_advice_log2_bytes = 0` are correct: the
`time_log2 = 128` bound already counts building `phi`, all squarings, the gcd,
field sampling and both attempts. The cost model's rule that "a stored collision
is not a cheap construction" is respected — the submitted cost is the generic
construction cost, independent of the stored witness.

## 5. Memory and success probability

- **Memory.** `g`, `h` and the work polynomials have `D+1 ~ 2^20.9` coefficients
  of 32 bytes (`~2^26` bytes), a few live at once; schoolbook needs no transform
  workspace. We submit the conservative `memory_log2_bytes = 30.0` (`1 GiB`);
  cost-axis contribution `max(0, 30 - 20) = 10`.
- **Success probability.** We submit the conservative `success_probability = 0.39`
  (the policy minimum). The success event (two distinct canonical inputs with equal
  digest) and the coin space (the choice of `nk` and `c`) are fully specified. The
  per-run success available is higher: `phi` is non-injective (the exhibited
  collision proves it directly — a permutation polynomial would have none), and for
  a non-injective degree-`D` polynomial the number of field values with `>= 2`
  preimages is `>= (p-1)/D` (value-set bound), so a uniform `c` yields a second root
  of `phi - phi(c)` with probability `>= 1/D` per attempt and `>= 1 - e^{-1} ~ 0.63`
  over `D` attempts. We nonetheless claim only `0.39`, and the exhibited instance
  realized a success.

## 6. Declared scalar and scope of the claim

`rounds = 1`, `time_log2 = 128.0`, `memory_log2_bytes = 30.0`,
`success_probability = 0.39`, so
`normalizedTimeMemoryLog2 = 128.0 + max(0, 30 - 20) = 138.0`.

We make no claim of improving a qualified baseline. The organizer reference
`poseidon-orchard-r1-nominal-v2` has status `nominal-reference-only`; its
exponent (`~127`) is neither a qualified baseline nor a proved total-computation
implementation, and `baseline_improved` is supplied only as the schema-required
reference identifier. This submission asks to qualify on its own merits: a
verified collision at the selected round count, together with an honest finite
upper bound on the construction cost. Whether that scalar advances the frontier
is for Yukon's separate promotion comparison to decide, not something asserted
here.
