# Reduced Orchard Poseidon (r=1): an organizer-verified collision at generic cost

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

## 2. The collision (organizer-verified)

The attached certificate (`certificates/manifest.json`, `collision_a.bin`,
`collision_b.bin`) supplies two distinct canonical 64-byte inputs
`message_a = nk || rho_a` and `message_b = nk || rho_b` (identical `nk`,
`rho_a != rho_b`) with `H(nk, rho_a) = H(nk, rho_b)`. The organizer checker
`verifier/certificates.py:verify_certificates` recomputes both digests on the real
target and returns `status: verified`, with common digest
`b4533e9a412e254a2651612201bf5d18bd4e78995eeec04de13d6ad9b6a7352f`. This is a
proven, checker-confirmed fact, not a modeling claim.

## 3. Algorithm and probability space

The success event is: output two distinct canonical messages of this target with
equal 256-bit digest. The coin space is the attacker's randomness. A generic
collision finder (e.g. a memoryless cycle-finding walk / parallel collision
search over the digest function `rho -> H(nk, rho)` for fixed `nk`) reaches the
event after `O(2^(n/2))` evaluations for an `n = 256`-bit digest, using negligible
memory. The attached witness demonstrates the event is attainable on this target.

## 4. Declared cost (conservative, generic)

We charge the **generic** collision cost and claim no improvement over it. For an
`n = 256`-bit digest, a generic collision costs on the order of `2^(n/2) = 2^128`
target-compressions; memoryless parallel collision search attains it with
negligible memory. We therefore declare

```
time_log2            = 129.0     target-compressions   (>= generic ~2^127.5)
memory_log2_bytes    = 20.0      (memoryless search; cost-axis term max(0,0)=0)
preprocessing_log2   = 0
nonuniform_advice_log2_bytes = 0
success_probability  = 0.39
```

`time_log2 = 129.0` is a sound upper bound: a generic collision search attains the
success event within this budget, and the submission relies on nothing cheaper.
Memory is negligible (`<= 2^20` bytes) for a cycle-finding / parallel-collision
search, so the cost-axis memory term is `max(0, 20 - 20) = 0`. The full search
cost is charged to `time`; there is no precomputation, table, or non-uniform
advice, consistent with the cost model's rule that a stored collision is not a
cheap construction -- `time_log2 = 129.0` is the generic construction cost, not
the cost of emitting the stored witness.

## 5. Success probability

We declare the conservative `success_probability = 0.39` (policy minimum). The
success event and coin space are specified in Step 3; a generic collision search
run to the `2^129` budget above meets the event with probability well above `0.39`
(a birthday search at `2 * 2^(n/2)` evaluations succeeds with probability
`~1 - e^{-2} > 0.86`), so `0.39` is amply covered.

## 6. Declared scalar and scope

`rounds = 1`, `time_log2 = 129.0`, `memory_log2_bytes = 20.0`,
`success_probability = 0.39`, so
`normalizedTimeMemoryLog2 = 129.0 + max(0, 20 - 20) = 129.0`.

This submission makes a single, conservative claim: an organizer-verified
collision of the reduced `r = 1` target exists and is attainable within the
generic collision budget. It asserts no sub-generic speedup. The organizer
reference `poseidon-orchard-r1-nominal-v2` has status `nominal-reference-only`;
`baseline_improved` is supplied only as the schema-required reference identifier.
