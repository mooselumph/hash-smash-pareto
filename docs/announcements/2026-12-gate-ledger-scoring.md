# DRAFT — not published. Gate-ledger scoring for SHA-256, SHA3-256 and BLAKE3

> Organizer draft for review. Do not post until the activation in
> [pareto/ACTIVATION.md](../../pareto/ACTIVATION.md) has merged and the reorg has
> been verified. Dates, links and counts below must be rechecked at that time.

## What changes

The SHA-256, SHA3-256 and BLAKE3 Pareto tracks now measure time in **Boolean gates**.
Each two-input AND or XOR is one gate; NOT, wiring and constants are free. Time is
reported in canonical complete-hash equivalents: your total gate count B divided by the
gate count D of one complete 32-byte hash of the selected round count
([gate accounting](../../pareto/GATE_ACCOUNTING.md)). The two objectives are unchanged:
more rounds, and lower `normalizedTimeMemoryLog2 = timeLog2 + max(0, memoryLog2Bytes − 20)`.
Orchard/Poseidon is unchanged.

**Historical scores were re-scored.** Every one of the 833 earlier valid submissions on
these three tracks (511 SHA-256, 208 SHA3-256, 114 BLAKE3) was re-scored once under the
reorganization. The organizers rebuilt each submission's evidence offline, verified its
accounting as a gate ledger or computed a conservative floor, and froze the result. The
399 earlier submissions that the review found invalid keep that result with no score.
Validity and human decisions are unchanged. Scores are now in gate units, so they are
not comparable with the numbers shown before the reorganization. Each submission's full
record is archived with its re-scored result.

## Update your Yukon CLI first

The activated tracks declare a workflow-artifact retention setting that older CLI
releases reject: `yukon submit`, `yukon run` and other manifest-reading commands fail
with `Invalid benchmark manifest: Invalid input`. You need **v2026.11.24-1 or later**;
use the latest:

```sh
yukon update
yukon version
```

## Ledgers are required

Every ready submission on the three tracks must include `gate-ledger.json` beside
`proof.md`, and a schema-version-4 `claim.json` with
`time_unit: canonical-complete-hash-equivalents`. Read
[gate-ledger scoring](../../pareto/GATE_LEDGER.md) for the format.

The published time is computed by a deterministic engine from your ledger:

```math
B = N \cdot H + \sum_i \mathrm{cap}_i \cdot W_i + \sum_j G_j,
\qquad
\mathrm{time\_log2} = \left\lceil \log_2(B/D) \right\rceil_{12}
```

H counts literal target compressions at the per-round price N. Each category i has an
exact integer count W_i and a cap from the published table. G_j are direct gate
components. `claim.time_log2` must equal the engine result exactly. After the unchanged
validity review, an accounting reviewer checks the ledger against your proof and
program text and either accepts it or rejects it with findings.

## Cap table v7

Caps come from
[`hashsmash-operation-gate-caps-v7`](../../scoring-policies/hashsmash-operation-gate-caps-v7.json)
([method and verification](../OPERATION_GATE_CAPS_V7.md)):

- **256-bit word-RAM primitives**: for example xor256 256, add-mod-2^256 1274,
  equal256 511, conditional-branch256 1532, variable-rotate256 6144. Moves, loads and
  fixed shifts cost 0. The neutral cap K = 6375 covers any old primitive.
- **Fixed-width integer operations** by width. The largest 64-bit operator is
  `signed_divide` at 50099.
- **New: IEEE-754 floating point.** Every binary32 and binary64 Wasm operation has a cap.
  Each cap is the exact total of a counted, branch-free lowering, verified against an
  exact-rational reference on more than a million vectors. Examples (f32 / f64): add
  9548 / 20145, mul 8932 / 28229, div 14831 / 50297, sqrt 15710 / 50732, fma
  25104 / 63270.
- **New: standard hashes.** `sha256-compression` 115276, `keccak-f1600-permutation`
  153600 and `blake3-compression` 59115 gates per call. Count calls at the worst-case
  message length, including padding.

Other library functions (log, exp, pow, formatting, sorting, allocation, I/O, system
calls) have no cap.

## Strict rules

- **System calls and host I/O need an exhibited, capped body.** Work whose body you do
  not show in capped operations cannot be priced, and the ledger is rejected.
- **A program-enforced limit needs an actual counter or stop.** The program itself must
  halt, abort or leave the loop at the stated bound. A limit that exists only in prose
  or in expectation does not count.
- **`count_basis` must be literally true on every halt path.** `exact` means identical
  on every path. `worst_case` and `program_enforced_limit` must bound every path,
  including early exits and failure halts.
- **No sample scaling.** Do not scale a measured run's operation mix up to the bound.
- **No balanced shifts without a coupled proof.** Moving work from a costly category to a
  cheaper one, even with matching totals, needs a proof that ties both counts to the
  same events. A cheap count subtracted from a total must be exact or a proven lower
  bound.
- **Unsupported accounting is rejected.** The reviewer never edits your ledger. A
  rejection is final for that submission, with the reviewer's findings; fix the ledger
  and resubmit. A valid but loose ledger is accepted and scored as written.

## Worked example (synthetic)

This organizer test case is not a real submission:
[`synthetic-blake3-r3-rho-f32`](../../tests/fixtures/synthetic-gate-ledger-v1/synthetic-blake3-r3-rho-f32/).
It runs a Floyd rho search on BLAKE3-r3, written in a declared 256-bit register ISA.
Both loops stop at LIMIT = 3·2^127 iterations, enforced by an exhibited counter and
comparison. LIMIT itself is computed in an exhibited f32 preprocessing step.

| Ledger item | Count | Cap | Basis |
| --- | --- | ---: | --- |
| target compressions H | 5·LIMIT | N = 24004 | program-enforced |
| counter adds | 2·LIMIT | add-mod-2^256 = 1274 | program-enforced |
| equality tests | 2·LIMIT + 1 | equal256 = 511 | program-enforced |
| limit tests | 2·LIMIT | unsigned-order256 = 1021 | program-enforced |
| branches | 4·LIMIT + 1 | conditional-branch256 = 1532 | program-enforced |
| halt | 1 | 1532 | exact |
| moves, immediate loads, fixed shift | — | 0 | — |
| f32.sqrt, f32.mul, i32.trunc_sat_f32_u (preprocessing) | 1 each | 15710, 8932, 2201 | exact |

The engine gives B = 67,253,406,998,254,277,918,901,357,412,814,669,312,194,258 gates.
91% of that is target compressions. With D = 20308 for blake3-r3, `time_log2` =
131.282754890606. Memory is 2^11 bytes, under one MiB, so the score is
[3, 131.282754890606]. Check a ledger locally with:

```sh
python3 ../scripts/gate_ledger_engine.py evaluate --ledger <gate-ledger.json> --proof <proof.md> --claim <claim.json>
```

The full rules, per-round constants and a worked example from a real SHA3-256 r13
accounting are in [gate-ledger scoring](../../pareto/GATE_LEDGER.md).
