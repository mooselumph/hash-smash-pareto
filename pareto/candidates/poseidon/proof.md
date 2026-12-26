# Ordinary collision for reduced Orchard Poseidon (8 full + 2 partial rounds) by univariate root-finding

Target profile `poseidon-orchard-r2-prefix-v1`; reference `verifier/poseidon.py:digest`.
Cost model `orchard-field-ram-v2` (C(2) = 258). Score policy `hashsmash-orchard-tm-v1`:
normalizedTimeMemoryLog2 = timeLog2 + max(0, memoryLog2Bytes - 20).

The argument is organized as numbered proof steps. Step 3 is a rigorous algebraic
fact (degree). Step 5 is a rigorous cost bound. Step 7 is the single heuristic
dependency (root existence probability), justified by standard, self-contained
mathematics; it is declared as heuristic `root-count-poisson` and is relevant only
to the retry constant and the reported success probability, not to the dominant
cost or the memory bound.

## Step 1 — Exact target and attack class

The digest is halo2 `P128Pow5T3` `ConstantLength<2>` over the Pallas base field
`p = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001`
(`p ≈ 2^254.99`; `p - 1` is divisible by `2^32`, i.e. 2-adicity 32). For canonical
inputs `nk, rho` (each a 32-byte little-endian integer `< p`):

```
H(nk, rho) = Perm( [nk, rho, 2^65] )[0]         (the entire first field element, 32 LE bytes).
```

`Perm` applies, in order, original full rounds 0..3, the first `r = 2` original
partial rounds (indices 4,5), then original full rounds 60..63, with the deployed
halo2_poseidon 0.2.0 round constants and MDS. A full round adds the round
constants, raises all three coordinates to the 5th power, then applies the dense
`3x3` MDS. A partial round raises only coordinate 0 to the 5th power, then applies
the MDS. Because `gcd(5, p-1) = 1`, `x -> x^5` is a bijection of `F_p`.

Attack class: ordinary collision. Goal: two distinct canonical pairs
`(nk_A, rho_A) != (nk_B, rho_B)` with `H(nk_A, rho_A) = H(nk_B, rho_B)` as full field
elements. This is exactly the profile relation; it is not free-start,
compression-only, near-collision, encoding-alias or quantum.

## Step 2 — Reduction to univariate root-finding

Fix field constants `nk_A, rho_A` and `nk_B` with `nk_B != nk_A`, and set the
target `t = H(nk_A, rho_A) in F_p`. Regard the second argument as the single
indeterminate `X`; then `H(nk_B, X)` is a polynomial `F(X) in F_p[X]` (a
composition of the `x^5` monomial maps and the affine constant/MDS maps). Define

```
g(X) = F(X) - t   in F_p[X].
```

If `rho_B in F_p` is a root of `g`, then `H(nk_B, rho_B) = t = H(nk_A, rho_A)`, a
collision, and the two pairs are distinct because `nk_A != nk_B`. Both pairs are
canonical: `nk_A, rho_A, nk_B` are chosen in `[0, p)` and `rho_B` is a field
element. So an `F_p`-root of `g` is an admissible collision.

## Step 3 — Algebraic degree of `F` (rigorous)

Claim: `deg F = 5^(8 + r)`, independent of the constant and MDS values.

Proof. Track, as the construction proceeds, the degree in `X` of each state
coordinate. Initially `(deg_0, deg_1, deg_2) = (0, 1, 0)` since `X` sits in
coordinate 1. In a full round, the `x^5` layer multiplies each coordinate's degree
by 5, and the dense MDS replaces each output coordinate by an `F_p`-linear
combination of all three, whose degree is the maximum of the inputs (the top
coefficients of distinct powers cannot cancel inside a single linear combination of
polynomials of distinct degrees; and a generic/deployed MDS has nonzero entries).
Thus after the first full round all three coordinates have equal degree, and every
subsequent round multiplies that common degree by 5: a full round via the `x^5`
layer on all coordinates, a partial round because coordinate 0 (the running
maximum) is raised to the 5th power and the MDS propagates `5*(max)` to every
coordinate. With 8 full rounds and `r` partial rounds, and `X` present from the
start,

```
deg F = 5^(8 + r).
```

For `r = 2`: `deg F = 5^10 = 9,765,625` (`log2 = 23.2192`). (For `r = 1`:
`5^9 = 1,953,125`.) This is an exact algebraic consequence of the specified
schedule; it uses no probabilistic assumption. The full-round degree `5^8` is what
makes full Orchard (`r = 56`, degree `5^64 ≈ 2^148.6`) immune to this attack; the
admitted reduced counts collapse the degree to a tiny value. ∎

## Step 4 — Algorithm (concrete, executable in principle)

Pallas-field-RAM algorithm. One target-compression unit = one reduced permutation =
`C(2) = 258` charged primitive operations.

```
Input: selected target H (8 full + 2 partial rounds), field p.
Precompute NTT twiddles for length N = 2^25 (= smallest power of two >= 2*deg F - 1;
   available because 25 <= 32 = 2-adicity of p).
Sample nk_A, rho_A uniformly in [0,p); t <- H(nk_A, rho_A).   # one permutation call
for attempt = 1 .. B:                                          # B = 3 (Step 7)
    sample nk_B uniformly in [0,p), nk_B != nk_A
    F <- coefficient vector of X |-> H(nk_B, X)               # symbolic eval, NTT products
    g <- F - t
    h <- X^p mod g                                            # square-and-multiply mod g
    s <- gcd(h - X, g)                                        # product of distinct F_p linear factors
    if deg s >= 1:
        rho_B <- any root of s (Cantor-Zassenhaus equal-degree split, degree-1 target)
        assert H(nk_B, rho_B) == t                            # verified against reference digest
        return (nk_A, rho_A), (nk_B, rho_B)
```

The output is checked directly against `verifier/poseidon.py:digest`. The algorithm
is Las Vegas; Step 5 bounds its work and Step 7 its success probability. Polynomial
multiplication uses the number-theoretic transform (NTT) over `F_p`, which exists at
the required length because `p` has 2-adicity 32.

## Step 5 — Time accounting under orchard-field-ram-v2 (rigorous upper bound)

Let `D = deg F = 5^10`, `N = 2^25`. All quantities are charged primitive operations
(field add/sub/mul, 256-bit load/store, comparison), weight 1 each; the normalized
time is then `T = H + W/C(2)` with `H = O(1)` reference permutation calls (absorbed)
and `W` the primitive-operation total.

1. One length-`N` radix-2 NTT: `(N/2)*log2 N = 2^24 * 25 = 419,430,400` butterflies.
   Charge each butterfly conservatively as 7 primitive operations (1 multiply, 2
   add/sub, 2 loads, 1 store, 1 twiddle load): `NTT <= 2.936e9` (`2^31.45`).
2. One polynomial product (operands of degree `< D`): 2 forward NTTs + `N` pointwise
   multiplications + 1 inverse NTT + `N` scalings
   `M <= 3*NTT + 2N = 8.88e9` (`2^33.05`).
3. One multiplication modulo `g`: one product + Newton reduction (2 products) `<= 3M`.
4. `X^p mod g` (dominant): `p` has 255 bits, so square-and-multiply uses `<= 255`
   squarings and `<= 254` multiplications `= 509` modular multiplications:
   `509 * 3M <= 1.354e13` (`2^43.62`).
5. Building `g` through the 12-round schedule: `<= 12` rounds with `<= 3` products
   each at degree `<= D`, `<= 40M = 3.6e11` (`2^38.4`).
6. `gcd(h - X, g)` by fast (half-)GCD, `O(M log D)`: `<= 60M = 5.3e11` (`2^39.0`).
7. Equal-degree root extraction from `s` (`deg s = O(1)`): negligible, `< 2^30`.

Per attempt: `< 1.45e13` (`2^43.71`). The budget charges `B = 3` attempts (Step 7):

```
W <= 3 * 1.45e13 = 4.35e13 < 2^46   charged primitive operations
timeLog2 = log2(W) - log2(258) <= 46 - 8.0112 = 37.99  ==>  claim time_log2 = 38.0 (upper bound).
```

Schoolbook arithmetic or a tighter NTT constant would only lower this; the claim is
a strict upper bound. The cost is dominated by item 4, which is deterministic and
independent of the Step-7 heuristic.

## Step 6 — Memory accounting

The working set is dominated by the length-`N` NTT buffers: two in-place
operand/accumulator buffers, one precomputed Newton inverse of `g` (`~N`), and the
twiddle table (`N/2`), i.e. `~3.5 N` field elements of 32 bytes, plus the degree-`D`
polynomial `g`:

```
memory <= 3.5 * 2^25 * 32 + 2^23.22 * 32 bytes ~ 3.6 GiB < 2^32 bytes
==> claim memory_log2_bytes = 32.0,  cost-axis contribution max(0, 32 - 20) = 12.
```

A degree-`2^23.22` polynomial must be stored (`>= 320 MiB`), so
`memoryLog2Bytes >= 28.2` for any variant of this algorithm; `32.0` is a
conservative working bound. Hence `normalizedTimeMemoryLog2 = 38.0 + 12 = 50.0`.

## Step 7 — Probability space and success probability (heuristic `root-count-poisson`)

Probability space: fresh independent algorithmic coins are the uniform draws
`nk_A, rho_A in [0,p)` and the sequence of uniform draws `nk_B in [0,p) \ {nk_A}`;
the selected permutation is fixed. The success event is that the algorithm outputs
two distinct canonical pairs with equal digests, i.e. that some attempt's `g` has an
`F_p`-root.

For a fixed `nk_B` and the in-image target `t`, write `phi(X) = H(nk_B, X)`, a degree
`D = 5^(8+r)` polynomial, and `g = phi - t`. The number of `F_p`-roots of `g` equals
`|phi^{-1}(t)|`. The single heuristic is:

> **H(root-count).** The degree-`D` polynomial `phi` is non-exceptional and its
> value/preimage statistics match those of a uniformly random map `F_p -> F_p`.

Mathematical basis (reproduced, self-contained). Under the uniform random-map model,
for fixed `t`, `|phi^{-1}(t)|` is `Binomial(p, 1/p)`, which converges to a
`Poisson(1)` law as `p -> infinity`. Hence `E[|phi^{-1}(t)|] = 1` and

```
Pr[ g has at least one F_p-root ] = Pr[ |phi^{-1}(t)| >= 1 ] -> 1 - e^{-1} ≈ 0.6321.
```

Equivalently, the value set `phi(F_p)` has density `1 - e^{-1}`: this is the
classical value-set law for a generic polynomial of degree `2 <= D < p`
(Birch–Swinnerton-Dyer / Uchiyama), and the `1 - 1/e` figure is precisely the
expected image density of a random map. The only content needed here is a positive
constant lower bound on the per-attempt root-existence probability, which the law
supplies as `1 - 1/e`.

Why `phi` is non-exceptional (the heuristic's scope). Exceptional polynomials —
permutation polynomials and the few families with abnormally small value set
(linearized polynomials, monomials with `gcd(D, p-1) != 1`, Dickson polynomials,
and their compositions) — are rigidly structured and form a vanishingly small
subfamily of all degree-`D` polynomials. `phi` is a dense polynomial produced by
alternating `x^5` monomial layers with affine (MDS + round-constant) layers of the
deployed Poseidon; it exhibits none of these structures (in particular it is not a
monomial, and `gcd(D, p-1) = gcd(5^{10}, p-1) = 1` would make even the *monomial*
`X^D` a permutation, so monomial-type exceptionality is the only structured risk and
`phi` is far from a monomial). Treating such polynomials as generic is the standard
and designer-endorsed assumption in the cryptanalysis of arithmetization-oriented
primitives (Poseidon, Rescue, Griffin, ...), where the security argument itself
models round polynomials as generic of their degree. This is plausible,
not-fully-established mathematics: a specific `phi` could in principle be
exceptional, which is absorbed by re-randomizing `nk_B` across attempts.

Budget and success claim. With `B = 3` independent `nk_B` draws and per-attempt
root-existence probability `>= 1 - e^{-1}`,

```
Pr[success] >= 1 - (e^{-1})^3 = 1 - e^{-3} = 0.9502  ==>  claim success_probability = 0.95 (>= 0.39),
```

and Step 5 already charges all three attempts. The heuristic affects only the small
constant `B = 3` (about 1.6 bits of the time budget) and the success-probability
field; the dominant time (Step 5, item 4) and the memory bound (Step 6) are
deterministic given the proven degree (Step 3).

## Step 8 — Resulting Pareto point, scope and limitations

- **Pareto point.** `rounds = 2`, `time_log2 = 38.0`, `memory_log2_bytes = 32.0`,
  `success_probability = 0.95`, so `normalizedTimeMemoryLog2 = 50.0`, versus the
  organizer nominal reference `127` (generic birthday search). This is a concrete
  algebraic collision, not a birthday search.
- **Rigorous vs heuristic.** The degree (Step 3), the reduction (Step 2), and the
  dominant cost and memory (Steps 5–6) are rigorous. The only heuristic is the
  per-attempt root-existence probability (Step 7), supported by the standard
  value-set / random-map law and relevant only to the retry constant and the
  success-probability field.
- **No bundled large-field certificate.** Producing an explicit colliding pair
  requires executing `~2^44` field operations with several GiB of memory and a fast
  finite-field library; the organizer experiment sandbox (128 MiB, 20 s, standard
  library) and the local environment cannot run it, so no `python-message-pairs-v1`
  experiment is declared. The submission is therefore an estimate-based exploratory
  bound whose correctness rests on the rigorous algebra of Steps 2–6 and the
  plausible value-set law of Step 7. The attack is fully specified and reproducible
  with such a library.
- **Possible improvements (not claimed).** A space-reduced root-finder would cut the
  `+12` memory penalty that dominates the gap to `time_log2 = 38`. A multivariate /
  Groebner or meet-in-the-middle formulation introducing an intermediate-state
  variable could lower the effective degree below `5^(8+r)` and improve both axes.
