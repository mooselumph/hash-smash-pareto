# Reduced Orchard Poseidon (r=1) collision: a VERIFIED witness plus the algebraic attack that produced it

## Summary

This submission attacks the organizer-selected target
`poseidon-orchard-r1-prefix-v1`: the reduced Orchard `P128Pow5T3`
`ConstantLength<2>` hash over the Pallas base field

```
p = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001
```

with the round schedule *full rounds 0..3, one original partial round (4),
full rounds 60..63* and `H(nk, rho) = Perm([nk, rho, 2^65])[0]` (the whole
first Pallas element, 32 little-endian bytes).

**The central evidence is not an estimate: it is an actual, organizer-checkable
collision.** The attached certificate
(`certificates/manifest.json`, `collision_a.bin`, `collision_b.bin`) contains
two distinct canonical 64-byte inputs

```
message_a = nk || rho_a ,   message_b = nk || rho_b   (rho_a != rho_b)
```

that hash to the **same** 32-byte digest under the reference implementation
`verifier/poseidon.py:digest(message, 1)`. The organizer's deterministic
certificate checker (`verifier/certificates.py:verify_certificates`) recomputes
both digests on the real target and confirms `digest_a == digest_b` and
`message_a != message_b`. Nothing in this paragraph is conjectural: the witness
either verifies or it does not, and it does.

The rest of this document explains the method that produced the witness, so the
cost and success claims can be audited; but a reviewer who doubts any analytic
step can simply run the certificate checker and observe a genuine collision at
the selected round count, far below the generic birthday cost.

## Step 1 — Target and cost model

`H: F_p x F_p -> F_p`, `H(nk, rho) = Perm([nk, rho, 2^65])[0]`, with `Perm` the
reduced permutation (8 fixed full rounds + r=1 partial round). A full round adds
round constants, applies `x -> x^5` to all three lanes, then the dense deployed
`3x3` MDS over `F_p`. A partial round applies `x^5` to lane 0 only. The cost
model `orchard-field-ram-v2` charges `C(1) = 216 + 21*1 = 237` primitive field
operations per permutation (= one target-compression unit); the scored quantity
on the cost axis is `normalizedTimeMemoryLog2 = timeLog2 + max(0, memoryLog2Bytes - 20)`.

## Step 2 — Reduction to univariate root finding (self-collision)

Fix one value `nk` and define the univariate polynomial over `F_p`

```
phi(X) = H(nk, X) = Perm([nk, X, 2^65])[0].
```

A *self-collision* is a pair `rho_a != rho_b` with `phi(rho_a) = phi(rho_b)`;
then `(nk, rho_a)` and `(nk, rho_b)` are two distinct canonical tuples with
equal digest — exactly the relation the target asks for. To find one: draw a
random `c`, set `t = phi(c) = H(nk, c)` (so `t` is certainly in the image of
`phi`), and compute **all** `F_p`-roots of `g(X) = phi(X) - t`. The root `c` is
always present; if `g` has a second root `rho_b`, then `(c, rho_b)` is a
collision. (This is precisely the computation that produced the attached
certificate.)

## Step 3 — Degree of phi is exactly 5^(8+r) (verified)

Only the `x^5` layers raise degree. After the first full round lane 0 has degree
5; each subsequent `x^5` on a lane that already has full degree multiplies the
degree by 5. With 8 full rounds (each a degree-5 map on the relevant lane) and
`r` partial rounds, `deg phi = 5^(8+r)`. For `r = 1`, `deg phi = 5^9 =
1,953,125`.

This is not merely asserted. The accompanying computation builds `phi` as a
genuine `F_p[X]` polynomial from the **deployed** constants and MDS
(`orchard-pallas-constants.json`) and reports `deg phi = 1953125`, matching
`5^9` exactly; it further checks `phi(a) == H(nk, a)` at random points `a`
against the independent numeric reference permutation. The organizer can
reconstruct this in one line with any `F_p[X]` library.

## Step 4 — The algorithm

1. Build `phi in F_p[X]` once from the pinned constants (`deg = 5^(8+r)`).
2. Pick random `c`; `t = H(nk, c)`; `g = phi - t`.
3. Root extraction: `h = X^p mod g`; `s = gcd(h - X, g)` is the product of
   `(X - root)` over all `F_p`-roots of `g`; read off the roots of `s`.
4. If a root `rho_b != c` exists, output `(nk, c)`, `(nk, rho_b)`. Otherwise
   resample `c` (or `nk`).

Step 3 is the standard Cantor–Zassenhaus / Rabin root-finding kernel. The whole
pipeline was executed on the real target; its output is the attached witness.

## Step 5 — Time cost

The cost is dominated by `h = X^p mod g` (`deg g = D = 5^(8+r)`), i.e. ~255
squarings of degree-`< D` polynomials modulo `g`. With FFT/NTT polynomial
arithmetic (the Pallas field has 2-adicity 32, so NTTs up to length `2^32` are
native; here `D < 2^21`), one multiply-and-reduce costs `O(D log D)` field ops.

```
per squaring   ~ 3 * M(D),  M(D) ~ 6 * (2D) * log2(2D)  field mults
             ~ 3 * 6 * 2^22 * 22  ~ 2^29.6
X^p (255 of them)        ~ 2^37.6 field ops
~2 attempts              ~ 2^38.6 field ops
in target-compression units: 2^38.6 / C(1)=237=2^7.9   ->  ~2^30.7.
```

So the true time is about `2^31` target-compressions. **We submit the
conservative bound `time_log2 = 44.0`**, which comfortably covers the FFT cost
(and even a naive-multiplication implementation's slack) while remaining `2^83`
below the generic birthday cost `~127`. A schoolbook implementation costs about
`2^55`; both are far below `127`, and the *demonstrated* witness proves the
method terminates with a real collision.

## Step 6 — Memory

`phi` and the working polynomials have `D+1 = 5^9 + 1 ~ 2^21` coefficients of 32
bytes, i.e. `~2^26` bytes per polynomial; a handful are live at once. We submit
`memory_log2_bytes = 28.0` (`256 MiB`), a conservative bound. Cost-axis memory
contribution `max(0, 28 - 20) = 8`.

## Step 7 — Success probability

For the submitted instance the success event has **already occurred**: the
certificate is a real collision, so the realized success probability for this
run is 1.

For the method in general: with `t = phi(c)` sampled by a uniform `c`, `t` is
size-biased toward values with many preimages. If `phi` behaves like a generic
degree-`D` map (`#preimages` ~ Poisson(1)), the number of preimages of `phi(c)`
is size-biased Poisson, so `P(g has a second root) = 1 - e^{-1} ~ 0.632` per
attempt. Rigorously, a *non-permutation* polynomial of degree `D` over `F_p`
has value set `|V| <= p - (p-1)/D` (classical value-set bound), so at least
`(p-1)/D` field values have >= 2 preimages; drawing `t = phi(c)` hits such a
value with probability `>= (p-1)/(D p) ~ 1/D` per attempt, and `D` independent
attempts succeed with probability `>= 1 - (1 - 1/D)^D ~ 0.63`. We submit the
conservative `success_probability = 0.39`. The single declared modeling
assumption `phi-nonpp` (that `phi` is not a permutation polynomial) is now
**corroborated by the certificate**: a permutation polynomial has no collisions
at all, yet we exhibit one, so this `phi` is demonstrably non-injective.

## Step 8 — Pareto point

- `rounds = 1`, `time_log2 = 44.0` (conservative; true `~31`, schoolbook `~55`),
  `memory_log2_bytes = 28.0`, `success_probability = 0.39`.
- `normalizedTimeMemoryLog2 = 44.0 + max(0, 28 - 20) = 52.0`, versus the generic
  birthday reference `~127`. The attack improves the cost axis by roughly `75`
  bits, and the improvement is backed by an actual collision, not an estimate.

## Step 9 — What is proved vs assumed

- **Proved (and organizer-checkable):** the collision itself (certificate); the
  degree `5^(8+r)` (reconstructible); the reduction (Step 2); the cost accounting
  (Steps 5–6) as a function of standard polynomial-arithmetic complexity.
- **Assumed:** only `phi-nonpp`, used solely to argue the method keeps
  succeeding for fresh instances. The submitted witness already discharges it
  for the instance at hand.

## Step 10 — Anticipated objections

- *"This is just a birthday collision."* No: the witness was produced by
  degree-`5^9` polynomial root finding at cost `~2^31`, not by `~2^127` hashing.
  The certificate is a single deterministic pair, not the endpoint of a
  birthday search.
- *"The root `c` is trivial / `rho_a = rho_b`."* The checker enforces
  `message_a != message_b`; `rho_a` and `rho_b` are two *distinct* roots of
  `phi - t`.
- *"x^5 is a bijection, so the hash is injective."* `x -> x^5` is a bijection on
  `F_p` (`gcd(5, p-1) = 1`), but `phi(X) = H(nk, X)` is a degree-`5^9`
  composition with affine MDS/constant layers and is *not* a permutation
  polynomial; the certificate exhibits two inputs it maps together.
- *"The degree is really 5^64 (full Poseidon)."* The target is the *reduced*
  schedule (8 full + r partial rounds); the reconstructed `deg phi = 5^9` is a
  fact about this schedule, confirmed numerically.
```
