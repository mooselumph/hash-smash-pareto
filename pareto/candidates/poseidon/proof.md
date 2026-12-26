# Ordinary collision for reduced Orchard Poseidon (8 full + 2 partial rounds) via univariate root-finding

Target profile: `poseidon-orchard-r2-prefix-v1`. Reference: `verifier/poseidon.py:digest`.
Cost model: `orchard-field-ram-v2` (C(2) = 258). Score policy: `hashsmash-orchard-tm-v1`,
normalizedTimeMemoryLog2 = timeLog2 + max(0, memoryLog2Bytes - 20).

## 1. Target restatement

The hash is halo2 `P128Pow5T3` `ConstantLength<2>` over the Pallas base field
`p = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001`
(`p ≈ 2^254.99`, 2-adicity 32, i.e. `2^32 | p-1`). On input two canonical field
elements `(nk, rho)` (each a 32-byte little-endian integer `< p`), the digest is

```
H(nk, rho) = Perm( [nk, rho, 2^65] )[0]            (whole first field element, 32 LE bytes)
```

where `Perm` is the reduced permutation applying, in order, original full rounds
0..3, the first `r = 2` original partial rounds (indices 4..5), then original full
rounds 60..63, with the deployed halo2_poseidon 0.2.0 constants and MDS. A full
round adds round constants, applies `x^5` to all three coordinates, then the dense
`3x3` MDS; a partial round applies `x^5` to coordinate 0 only. `gcd(5, p-1) = 1`, so
`x -> x^5` is a bijection of `F_p`.

An ordinary collision is two distinct canonical pairs `(nk_A, rho_A) != (nk_B, rho_B)`
with `H(nk_A, rho_A) = H(nk_B, rho_B)` (full-element equality). This is exactly the
relation in the profile; it is not a free-start, compression-only, near-collision,
encoding-alias or quantum result.

## 2. Attack overview

Fix three field constants `nk_A, rho_A, nk_B` with `nk_B != nk_A`, and set the
target `t = H(nk_A, rho_A)`. Viewed as a function of the single variable `X = rho_B`,
`H(nk_B, X)` is a univariate polynomial `F(X)` over `F_p`. Define

```
g(X) = F(X) - t  in  F_p[X].
```

Any root `rho_B in F_p` of `g` gives `H(nk_B, rho_B) = t = H(nk_A, rho_A)`, i.e. a
collision, and `(nk_A, rho_A) != (nk_B, rho_B)` because `nk_A != nk_B`. Because the
reduced construction has only eight full rounds and two partial rounds, `deg g` is
small enough (Step 3) that one `F_p`-root of `g` can be extracted with standard
polynomial arithmetic at cost far below the birthday bound (Step 5). If a particular
`g` has no `F_p`-root (probability `~1/e`, Step 7) we re-randomize `nk_B` and retry.

## 3. Algebraic degree of `F`

Track the degree of each state coordinate as a polynomial in the single input
variable (take `X = rho`, placed in coordinate 1; the other input `nk` is a
constant). A full round multiplies every coordinate degree by 5 (the `x^5` layer
raises each coordinate to the 5th power, and the dense MDS makes each output
coordinate the max of the three input degrees). A partial round multiplies only
coordinate 0's degree by 5, but after the first full round the MDS has already
spread `X` into all coordinates, so coordinate 0 carries the running maximum and the
dense MDS propagates `5 * (current max)` to every coordinate. Hence, once at least
one full round has run, **each round (full or partial) multiplies the running
degree by exactly 5**. With 8 full rounds and `r` partial rounds, and the input
variable present from the start,

```
deg F = 5^(8 + r).
```

For `r = 2`: `deg F = 5^10 = 9,765,625` (`log2 = 23.2192`). (For `r = 1`:
`5^9 = 1,953,125`.) This uses only that the MDS is dense and the `x^5` layers are
applied as specified; it does not depend on the specific constant values. The
recurrence and the absence of accidental top-coefficient cancellation were verified
by exact symbolic computation over a small field in Step 8.

## 4. Algorithm

Primitive-RAM algorithm over `F_p` (one target-compression unit = one reduced
permutation = C(2) = 258 primitive field/word operations):

1. Precompute the NTT twiddle tables for transform length `N = 2^25` (the smallest
   power of two `>= 2*deg F - 1 = 19,531,249`; available because `25 <= 32`). Cost
   `O(N)`, folded into the budget.
2. Sample canonical constants `nk_A, rho_A, nk_B` (`nk_B != nk_A`). Compute
   `t = H(nk_A, rho_A)` by one reference permutation call.
3. Build the coefficient vector of `F(X) = H(nk_B, X)` by evaluating the round
   function symbolically on polynomials: start from state `([nk_B], [0, 1], [2^65])`
   and apply the 12-round schedule, performing each `x^5` and each MDS entry by
   NTT-based polynomial multiplication / linear combination. Set `g = F - t`.
4. Compute `h(X) = X^p mod g(X)` by square-and-multiply over the `~255` bits of `p`,
   each modular multiplication being one NTT product plus one Newton reduction
   `mod g`.
5. Compute `s(X) = gcd(h(X) - X, g(X))`, the product of all distinct `F_p`-linear
   factors of `g` (fast half-GCD). If `deg s = 0` go to step 2 with a fresh `nk_B`.
6. Extract a root from `s` by Cantor-Zassenhaus equal-degree splitting (degree-1
   target). Output `(nk_A, rho_A)` and `(nk_B, rho_B)` where `rho_B` is a root.

The result is checked directly against `verifier/poseidon.py:digest`. The algorithm
is Las Vegas; its budget and success probability are fixed in Steps 5-7.

## 5. Time accounting (charged against `orchard-field-ram-v2`)

Let `D = deg F = 5^10`, `N = 2^25`. All counts below are primitive operations
(field add/sub/mul, 256-bit load/store, comparison), each weight 1.

- **One length-`N` NTT.** Radix-2 Cooley-Tukey: `(N/2) * log2 N = 2^24 * 25 =
  419,430,400` butterflies. Charge each butterfly conservatively as 7 primitive ops
  (1 mul + 2 add/sub + 2 loads + 1 store + 1 twiddle load):
  `NTT <= 419,430,400 * 7 = 2.936e9` ops (`2^31.45`).
- **One polynomial product `M`** (operands of degree `< D`): 2 forward NTTs +
  `N` pointwise multiplications + 1 inverse NTT + `N` scalings
  `<= 3*NTT + 2N = 8.81e9 + 6.7e7 = 8.88e9` ops (`2^33.05`).
- **One modular multiplication mod `g`**: one product + Newton reduction (2 products)
  `<= 3M = 2.66e10` ops.
- **`X^p mod g`** (dominant): `p` has 255 bits, so `<= 255` squarings `+ 254`
  multiplications `= 509` modular multiplications:
  `<= 509 * 3M = 1.354e13` ops (`2^43.62`).
- **Building `g`**: `<= 12` rounds, `<= 3` products each at degree `<= D`:
  `<= 40M = 3.6e11` ops (`2^38.4`).
- **`gcd(h - X, g)`** (fast half-GCD, `O(M log D)`): `<= 60M = 5.3e11` ops (`2^39.0`).
- **Equal-degree root extraction** from `s` (`deg s` is `O(1)`, mean `~1` by Step 7;
  bound `<= 64`): a handful of modular exponentiations of a degree-`<=64` polynomial,
  `< 2^30` ops. Negligible.

Per attempt: `<= 1.354e13 + 3.6e11 + 5.3e11 + build/twiddle setup < 1.45e13` ops
(`2^43.71`). Budget of `B = 3` attempts (Step 7):

```
W <= 3 * 1.45e13 = 4.35e13 < 2^46  primitive operations.
```

Normalized time `T = W / C(2) = 2^46 / 258`, so

```
timeLog2 = log2(W) - log2(258) <= 46 - 8.0112 = 37.99  ==>  claim time_log2 = 38.0.
```

The claim is an upper bound; schoolbook arithmetic or a tighter NTT constant would
only lower it, and `H` (reference permutation calls) is `O(1)` and absorbed.

## 6. Memory accounting

The working set is dominated by the NTT buffers at length `N = 2^25`: two in-place
operand/accumulator buffers, one precomputed Newton inverse of `g` (`~N`), and the
twiddle table (`N/2`), i.e. `~3.5 N` field elements of 32 bytes plus the degree-`D`
polynomial `g`:

```
memory <= 3.5 * 2^25 * 32 bytes + 2^23.22 * 32 bytes ~ 3.6 GiB < 2^32 bytes
==>  claim memory_log2_bytes = 32.0.
```

Cost-axis contribution `max(0, 32 - 20) = 12`, so
`normalizedTimeMemoryLog2 = 38.0 + 12 = 50.0`. Memory is inherent: the attack must
store a degree-`2^23.22` polynomial (`>= 320 MiB`), so `memoryLog2Bytes >= 28.2` for
any variant of this algorithm.

## 7. Success probability

For fixed `nk_B` and a target `t` that is itself a digest, `g(X) = H(nk_B, X) - t`
is a degree-`D` polynomial. Model `g` as a uniform random polynomial of that degree
over `F_p`; then its number of `F_p`-roots is asymptotically Poisson(1), so

```
P(g has >= 1 root in F_p) -> 1 - 1/e ~ 0.632.
```

With `B = 3` independent re-randomizations of `nk_B`,

```
P(success) >= 1 - (1 - 0.632)^3 = 1 - 0.368^3 = 0.9502  ==>  claim success_probability = 0.95,
```

comfortably above the required 0.39, and the budget of Step 5 already charges all
three attempts. The random-polynomial model is a declared score-critical heuristic
(id `root-count-poisson`); its direct consequence is only the small constant
`B = 3` (about 1.6 bits of the time budget) and the probability field, not the
dominant `X^p mod g` term. It is supported by the exact experiments in Step 8.

## 8. Experimental validation

All experiments use the exact round structure of the target (dense `3x3` MDS, `x^5`
S-boxes, full/partial schedule), reduced only in field size and full-round count so
they are computable exactly; the degree recurrence of Step 3 and the root statistics
of Step 7 are structural and field-independent.

- **Degree recurrence (exact, over `F_10007`).** For configurations with `F_lead`
  leading full rounds, `r` partial rounds and `F_trail` trailing full rounds, the
  exact symbolic degree of output coordinate 0 in the input variable was
  `5^(F_lead + F_trail + r)` in every tested case: `(1,0,1)->25`, `(1,1,1)->125`,
  `(1,2,1)->625`, `(2,0,2)->625`, `(2,1,2)->3125`, `(2,2,0)->625`, `(3,2,0)->3125`.
  This confirms the `deg F = 5^(8+r)` formula with no top-coefficient cancellation.
- **End-to-end collision (exact, over `F_10007`, schedule 2 full + r + 2 full).**
  Building the target `t` from a random input and solving `H(nk_B, X) = t` for a
  fresh `nk_B` yielded genuine colliding pairs verified against the reference round
  function: e.g. `r=1`, `(950, 8313)` collides with `(1, 1840)`; `r=2`,
  `(3488, 387)` collides with `(0, 3657)`.
- **Root-count statistics (exact).** Over 300 random `(nk_B, t = digest)` pairs the
  number of `F_p`-preimages had mean `~1.0` (`1.05` at `r=1`, `0.94` at `r=2`) and
  `P(>= 1) ~ 0.59-0.66`, with an empirical distribution close to Poisson(1)
  (`P0 ~ 0.34-0.41, P1 ~ 0.34-0.38, P2 ~ 0.16-0.20, ...`). This matches the `1 - 1/e`
  root-existence probability used in Step 7.

## 9. Scope, comparison and limitations

- **Comparison.** The organizer nominal reference is `127` (generic birthday /
  parallel collision search, `~2^127` permutation evaluations). This construction
  gives `normalizedTimeMemoryLog2 = 50.0` at `rounds = 2` (`timeLog2 = 38.0`,
  `memoryLog2Bytes = 32.0`), a reduction of `~77` in the cost axis. It is a concrete
  algebraic collision, not a birthday search.
- **Why it works here but not for full Orchard.** Full Orchard uses 8 full + 56
  partial rounds, giving `deg F = 5^64 ~ 2^148.6`; then `X^p mod g` alone costs more
  than birthday and the attack is not competitive. The admitted reduced counts
  `r = 1, 2` leave the degree at `5^9, 5^10`, which is tiny.
- **Heuristic scope.** The only heuristic is the random-polynomial root-count model
  (Step 7), affecting a small time constant and the success-probability field. The
  dominant time and the memory are deterministic given the degree. The degree itself
  is proven structurally and checked exactly (Step 8).
- **Limitations / possible improvements.** The bound uses a conservative NTT
  operation constant and a Newton reduction; a tighter implementation lowers
  `timeLog2`. A multivariate / Groebner or meet-in-the-middle formulation that
  introduces an intermediate-state variable could lower the effective degree below
  `5^(8+r)` and reduce both time and memory, but is not claimed here. The memory
  penalty (`+12`) dominates the gap to `timeLog2`; a space-reduced root-finder would
  improve the combined score. No concrete large-field collision pair is bundled
  (producing one needs a fast finite-field library executing `~2^44` operations);
  the claim is an estimate-based exploratory bound supported by the exact
  small-field validation above.
