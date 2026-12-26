# Reduced Orchard Poseidon (r=1): a verified collision by univariate root finding

## 1. Target

`poseidon-orchard-r1-prefix-v1`: the halo2 `P128Pow5T3` `ConstantLength<2>`
Poseidon hash over the Pallas base field
`p = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001`,
reduced schedule *full rounds 0..3, one partial round, full rounds 60..63*, with
`H(nk, rho) = Perm([nk, rho, 2^65])[0]` (the first permutation output element, 32
little-endian bytes). Reference `verifier/poseidon.py:digest`. Cost model
`orchard-field-ram-v2`: `C(1) = 216 + 21 = 237` field operations per permutation =
one target-compression unit; scored axis
`normalizedTimeMemoryLog2 = timeLog2 + max(0, memoryLog2Bytes - 20)`.

## 2. Verified collision (certificate)

The attached certificate (`certificates/manifest.json`, `collision_a.bin`,
`collision_b.bin`) provides two distinct canonical 64-byte inputs
`message_a = nk || rho_a` and `message_b = nk || rho_b` (identical `nk`,
`rho_a != rho_b`) with `H(nk, rho_a) = H(nk, rho_b)`. The organizer checker
`verifier/certificates.py:verify_certificates` recomputes both digests on the real
target and returns `status: verified`, common digest
`b4533e9a412e254a2651612201bf5d18bd4e78995eeec04de13d6ad9b6a7352f`. Messages are
distinct (`rho_a != rho_b`) and canonical (`nk, rho_a, rho_b < p`). The collision
is thus checker-confirmed, independent of any analysis below.

**Consequence.** Define `phi(X) = H(nk, X) = Perm([nk, X, 2^65])[0] in F_p[X]` for
this `nk`. The certificate gives `rho_a != rho_b` with `phi(rho_a) = phi(rho_b)`,
so `phi` is not injective, hence not a permutation polynomial of `F_p`. This is a
proven fact for the submitted `nk`.

## 3. Degree of phi

Only the `x^5` S-boxes raise the degree; with 8 full rounds and 1 partial round on
lane 0, `deg phi = 5^(8+1) = 5^9 = 1,953,125 =: D`. Building `phi` from the
deployed constants reproduces this degree and matches the numeric reference at
sampled points.

## 4. Algorithm (the method that produced the certificate)

Fix this `nk`. For independent uniform `c in F_p`:

1. form `g = phi - phi(c)` (degree `D`);
2. compute `h = X^p mod g` by square-and-multiply over the 255 bits of `p`;
3. `s = gcd(h - X, g)` is the product of `(X - r)` over all `F_p`-roots of `g`;
4. if `s` has a root `rho_b != c`, output `(nk, c), (nk, rho_b)` and stop.

The attached witness was produced by exactly this procedure. Every `F_p`-root of
`g` other than `c` is a partner for a self-collision `H(nk, c) = H(nk, rho_b)`.

## 5. Success probability (rigorous; value-set theorem)

The success probability concerns the algorithmic coins (the choice of `c`) for the
fixed `nk`. We declare `success_probability = 0.39` (the policy minimum), and it is
supported unconditionally, with no heuristic:

- `phi` is a non-permutation polynomial of `F_p` (Step 2 -- the certificate
  exhibits two distinct preimages of one value, which a permutation polynomial
  cannot have). This is proven for the submitted `nk`.
- Value-set theorem (Wan): a non-permutation polynomial of degree `D` over `F_q`
  has value set `|V| <= q - (q-1)/D`. Counting input mass
  (`sum_v #preimages(v) = p` over all `p` inputs; `#{v : >=1 preimage} = |V|`),
  `sum_{k>=2}(k-1) n_k = p - |V| >= (p-1)/D`, hence
  `#{ c in F_p : phi(c) has >= 2 preimages } = sum_{k>=2} k n_k >= (p-1)/D`.
- Therefore a uniform `c` makes `g = phi - phi(c)` have a second `F_p`-root with
  probability `>= 1/D` per attempt (that second root is the partner `rho_b`).
  Over `N = ceil(0.5 D) ~ 2^19.9` independent uniform `c`, success is
  `>= 1 - (1 - 1/D)^N >= 1 - e^{-1/2} ~ 0.393 > 0.39`.

Every step is a proven fact (certificate) or a classical theorem applied at the
actual dimensions; no genericity, independence-beyond-fresh-coins, or
random-oracle assumption is used.

## 6. Time cost (rigorous, schoolbook)

The method is univariate root finding of degree `D = 5^9`. Per attempt the cost is
dominated by `h = X^p mod g`: `255` modular squarings of degree-`<D` polynomials,
`< 4 D^2` field operations each (product `< 2 D^2`, reduction `< 2 D^2`), plus the
gcd and the one-time build of `phi` (`< D^2` each, absorbed):

```
per attempt  <  255 * 4 D^2 + D^2  <  2^10.4 * D^2                field operations
N attempts   <  2^19.9 * 2^10.4 * D^2  =  2^30.3 * 2^41.79  =  2^72.1  field ops
in units     =  2^72.1 / C(1)  =  2^72.1 / 237  ~  2^64.2  target-compressions.
```

We submit `time_log2 = 70.0`, conservatively above this rigorous `~2^64.2`
(FFT/NTT arithmetic over the 2-adic Pallas field lowers it to `~2^52`; we do not
rely on that). The full search is charged to `time`; `preprocessing_log2 = 0`,
`nonuniform_advice_log2_bytes = 0` -- fixing the message prefix `nk` and searching
over the suffix `rho` is a legitimate free choice for a collision attacker, not
advice, consistent with the rule that a stored collision is not a cheap
construction.

## 7. Memory

`g`, `h` and the work polynomials have `D + 1 ~ 2^20.9` coefficients of 32 bytes
(`~2^26` bytes); a few live at once. We submit the conservative
`memory_log2_bytes = 30.0`; cost-axis contribution `max(0, 30 - 20) = 10`.

## 8. Declared scalar and scope

`rounds = 1`, `time_log2 = 70.0`, `memory_log2_bytes = 30.0`,
`success_probability = 0.39`, so
`normalizedTimeMemoryLog2 = 70.0 + max(0, 30 - 20) = 80.0`.

This is an exploratory submission: an organizer-verified collision of the reduced
`r = 1` target, produced by the univariate root-finding method of Step 4, with the
success probability `0.39` supported unconditionally by the value-set theorem
(Step 5, no heuristic) and the time cost given by an explicit finite schoolbook
operation count (Step 6). No improvement over a qualified baseline is claimed;
`poseidon-orchard-r1-nominal-v2` has status `nominal-reference-only`, and
`baseline_improved` is supplied only as the schema-required reference identifier.
