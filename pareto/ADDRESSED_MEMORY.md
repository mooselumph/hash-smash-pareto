# Addressed memory in gate-ledger v3

The SHA-256, SHA3-256 and BLAKE3 source manifest proposes `hashsmash-gate-tm-v3`
in `collision-gates-v3` units. The selected Yukon verifier determines which
policy applies to a job. V3 keeps the canonical reference gate counts, reference
compression prices, claim schema 4, and one-MiB score formula. Use
[`hashsmash-gate-ledger-v3`](../schemas/hashsmash-gate-ledger-v3.schema.json) for
`gate-ledger.json` on that verifier. Earlier verifier versions have their own
ledger format and prices.

For a row of aligned word accesses, cite the number of operations, the proven
in-range index domain (`address_bits`, with `M = 2^address_bits` words), and the
relevant data bits (`width`, from 1 to 256). Use 256 unless the proof shows which
bits the work needs. An index into a non-power-of-two region can be padded to the
next power of two. Show any address mapping, masks, and control outside the
access itself, and charge their work. Peak memory alone does not determine the
reachable addresses. An input-dependent index into a precomputed table still
requires selection.

```json
{"table":"addressed_memory_caps","name":"read","width":14,"address_bits":10}
```

The engine supplies the cap value. A read costs `3 * width * (M - 1)` gates for a
binary multiplexer tree. A write costs `2 * (M - 1) + 3 * width * M` gates for an
enabled decoder and one multiplexer per bit in each word. Fixed-address reads
and unconditional assignments to fixed destinations can use wiring. A smaller
fully specified, counted circuit can go in `direct_gate_components`, with its
equivalence and surrounding work justified in the cited proof.

- Use `load_unsigned`, `load_signed`, or `store` in the same table for the
  published C/Wasm dereference lowering. Here `width` is 8, 16, 32, or 64. The
  verifier includes address and alignment overhead and charges all constituent
  full-word reads and writes at the row's bounded address domain.
- Use `memory_copy` or `memory_fill` for the published memory32 bulk lowering.
  Set `width` to `null` and supply a proven `max_bytes` (a nonnegative 32-bit
  integer). Use an address domain that bounds the source and destination word
  accesses. Other bulk operations need an exhibited lowering. Charge any
  additional segment, bounds, or control work outside the selected lowering.
- Use the old primitive table and its neutral `K` for covered non-memory work.
  A mixed aggregate must include a valid cap for every kind it can contain.

Use these commands from the repository root to populate and verify the exact totals.

```sh
python3 scripts/gate_ledger_engine.py --addressed-memory fill-totals --ledger gate-ledger.json --proof proof.md
python3 scripts/gate_ledger_engine.py --addressed-memory evaluate --ledger gate-ledger.json --proof proof.md --claim claim.json
```

For rollout, merge the reviewed verifier source onto the configured source
branch before creating the new Yukon verifier. Yukon pins the manifest and exact
source on creation. Existing score and validity history remains associated with
its original verifier. An older ledger needs revised accounting or an
owner-attested bound to contribute a point under the new score method. Activate
through the verifier head when the organizer has reviewed the new verifier.
