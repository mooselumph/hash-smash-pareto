# Gate-ledger scoring (SHA-256, SHA3-256, BLAKE3)

**Status: inactive.** These rules apply only after the organizer activates evaluator
policy `hashsmash-gate-ledger-v1-retained-v1` on the live benchmark, which happens
with the Pareto score reorganization ([activation](./ACTIVATION.md)). Once it is
active, the live benchmark's `paretoPolicies.scoring` has `id: hashsmash-gate-tm-v2`
and `reorg_policy` equal to that policy ID. Until then, keep following
[TASK.md](./TASK.md) without a ledger. Orchard/Poseidon never uses gate ledgers.

After activation, every ready SHA-256, SHA3-256 or BLAKE3 submission must include a
`gate-ledger.json` beside `proof.md`. The published time is computed from that
ledger by a deterministic engine, never from a judge's estimate.

## What you submit

- `claim.json` in [schema version 4](./schemas/claim-gate-ledger-v1.json):
  `schema_version: 4`, `"gate_ledger": "gate-ledger.json"`, and
  `claim.time_unit: "canonical-complete-hash-equivalents"`. `claim.time_log2` must
  equal the engine's `time_log2` exactly, and `claim.memory_log2_bytes` must equal the
  ledger's `memory_log2_bytes`.
- `gate-ledger.json` in schema
  [`hashsmash-gate-ledger-v2`](../schemas/hashsmash-gate-ledger-v2.schema.json), at most
  256 KiB.
- `proof.md`, which every ledger item cites by line.

Check the ledger locally before submitting. This runs only organizer code on your
files; it never executes them:

```sh
python3 ../scripts/gate_ledger_engine.py fill-totals --ledger candidates/blake3/gate-ledger.json --proof candidates/blake3/proof.md
python3 ../scripts/gate_ledger_engine.py evaluate --ledger candidates/blake3/gate-ledger.json --proof candidates/blake3/proof.md --claim candidates/blake3/claim.json
python3 ../scripts/gate_ledger_engine.py cite --proof candidates/blake3/proof.md 33 34
```

`fill-totals` prints the ledger with the engine's `totals`; `cite` prints citation
objects for proof lines.

## The bound

The engine computes:

```math
B = N \cdot H + \sum_i \mathrm{cap}_i \cdot W_i + \sum_j G_j
```

```math
\mathrm{time\_log2} = \left\lceil \log_2(B/D) \right\rceil_{12}
```

```math
\mathrm{score} = \mathrm{time\_log2} + \max(0,\ \mathrm{memory\_log2\_bytes} - 20)
```

Here H is the count of literal target compressions, W_i is the operation count of
category i, and G_j is the gate count of a direct gate component. The ceiling is
upward rounding to 12 decimal digits. All counts are exact nonnegative integers.

### Per-round constants

D is the canonical complete-hash denominator in
[`collision-gates-v2`](../cost-models/collision-gates-v2.json) `reference_gate_costs`,
for every supported round. N, the price of one target compression, comes from the
per-round registry in
[historical target conversions v2](../docs/HISTORICAL_TARGET_CONVERSIONS_V2.md). For example:

| Target | N | D |
| --- | ---: | ---: |
| blake3-r3 | 24004 | 20308 |
| sha256-r39 | 67133 | 59073 |
| sha256-r64 | 115276 | 107216 |
| sha3-256-r7 | 44800 | 38080 |
| sha3-256-r24 | 153600 | 146880 |

BLAKE3 r1 to r7 use N = 7172 + 8416·(r − 1). SHA-256 r39 to r64 and SHA3-256 r7 to
r24 are registered. Other rounds have no registered N yet: for those, H must be 0, and
compression work must be charged through categories or direct gate components.

### Cap table

Each category's `cap` names an exact entry: `{table, name, width, value}`. The value
must equal the published value in
[`hashsmash-operation-gate-caps-v7`](../scoring-policies/hashsmash-operation-gate-caps-v7.json)
(method and verification: [operation gate caps v7](../docs/OPERATION_GATE_CAPS_V7.md)).
The tables are:

- `old_word_ram_primitive_caps` (width `null`), from
  `collision-frontier-v5-k6375-v1` in the gate model:

  | Primitive | Gates |
  | --- | ---: |
  | and256, or256, xor256 | 256 |
  | not256, move256, load-immediate256, fixed-shift256, fixed-rotate256, one-word-load256, one-word-store256 | 0 |
  | add-mod-2^256, subtract-mod-2^256 | 1274 |
  | equal256, not-equal256 | 511 |
  | unsigned-order256, signed-order256 | 1021 |
  | conditional-branch256 | 1532 |
  | variable-rotate256 | 6144 |
  | variable-logical-shift256 | 6137 |
  | variable-arithmetic-right-shift256 | 6375 |
  | independent-uniform-random256 | 0 |

- `neutral_caps`: the single entry `K` = 6375 (width `null`), the largest old-primitive
  cap. It is valid for any covered old word-RAM primitive and asserts nothing about
  operation kind. Use it for aggregates instead of borrowing another primitive's label.
- `floating_point_caps` (width `null`): one entry per IEEE-754 binary32/binary64 Wasm
  operation (table below).
- `hash_caps` (width `null`): complete standard hash compressions and permutations
  (table below).
- `integer_caps_by_width`, `pointer_dereference_caps_by_width` and
  `full_product_caps`, for work your proof counts in C/Wasm-style fixed-width integer
  operations. The largest 64-bit integer operator is `integer_caps_by_width` 64
  `signed_divide` = 50099.

#### Floating-point caps

Each cap is the exact charged total of one branch-free program over the published
integer primitives, verified against an exact-rational IEEE reference on more than a
million vectors. Rounding is to nearest, ties to even, with subnormal inputs and outputs,
signed zeros and infinities. Every NaN result is the positive canonical NaN, which is
valid under Wasm's NaN rules.

| Operation | f32 | f64 |
| --- | ---: | ---: |
| add, sub | 9548 | 20145 |
| mul | 8932 | 28229 |
| div | 14831 | 50297 |
| sqrt | 15710 | 50732 |
| fma (single rounding) | 25104 | 63270 |
| min, max (NaN, and -0 < +0) | 746 | 1468 |
| ceil, floor | 1688 | 3363 |
| trunc | 1590 | 3169 |
| nearest (ties to even) | 2098 | 4189 |
| eq, ne, lt, le, gt, ge | 649 | 1289 |
| abs, neg | 32 | 64 |
| copysign | 96 | 192 |
| reinterpret | 0 | 0 |

| Conversion | Gates |
| --- | ---: |
| f64.promote_f32 / f32.demote_f64 | 6232 / 5573 |
| f32.convert_i32_s / _u, f32.convert_i64_s / _u | 3136 / 2886, 5781 / 5275 |
| f64.convert_i32_s / _u, f64.convert_i64_s / _u | 6001 / 5751, 6321 / 5815 |
| i32.trunc_f32_s / _u, i32.trunc_f64_s / _u | 2163 / 1913, 4089 / 3839 |
| i64.trunc_f32_s / _u, i64.trunc_f64_s / _u | 4533 / 4027, 4345 / 3839 |
| i32.trunc_sat_f32_s / _u, i32.trunc_sat_f64_s / _u | 2451 / 2201, 4377 / 4127 |
| i64.trunc_sat_f32_s / _u, i64.trunc_sat_f64_s / _u | 5109 / 4603, 4921 / 4415 |

Entry names are the Wasm names, for example `f64.div`, `f32.nearest`,
`i64.trunc_sat_f64_u` and `f64.convert_i64_s`. The trapping `trunc` caps include the
trap test.

#### Hash caps

| Entry | Gates per call | An n-byte message costs |
| --- | ---: | --- |
| `sha256-compression` (64 rounds, arbitrary state and block, feed-forward) | 115276 | ceil((n + 9) / 64) compressions (SHA-256, SHA-224) |
| `keccak-f1600-permutation` (24 rounds, arbitrary state) | 153600 | floor(n / r) + 1 absorbing permutations at rate r bytes (r = 136 for SHA3-256), plus ceil(out / r) − 1 squeezing permutations |
| `blake3-compression` (7 rounds, arbitrary CV, block, counter, length, flags; all 16 output words) | 59115 | max(1, ceil(n / 64)) block compressions plus max(1, ceil(n / 1024)) − 1 parent compressions; extended output adds one compression per further 64 output bytes |

Use the worst-case message length. Padding and length encoding are part of the counted
compressions. Other hashes and library functions have no cap.

## Counting the work

- **Every executed operation, in its real unit.** There is no accepted historical ledger
  for new work. Count each executed operation once, at the cap of the operation it
  actually is: 256-bit word operations at the old-primitive caps, fixed-width integer
  operations at `integer_caps_by_width`, and IEEE operations at `floating_point_caps`.
- **Floating point.** Count every executed floating-point operation, including inside
  loops, preprocessing and parameter scans. A category may group several kinds only at
  a cap at least as large as every kind it contains; for example, a mixed f64
  add/mul/div/sqrt loop can be priced at `f64.sqrt` (50732), or `f64.fma` (63270) if it
  also fuses. Integer work around the FP (indexing, loop control, comparisons) is
  charged separately.
- **Hashes.** Charge each library hash call as its compression or permutation count from
  the rule above, at the worst-case length.
- **No cap.** Other library functions (log, exp, pow, trigonometry, parsing and
  formatting, sorting, allocation, I/O, system calls) and bodies you do not exhibit have
  no cap. Exhibit the body in capped operations or the ledger is rejected.
- **Preprocessing is ordinary work.** Setup, constant selection, generators, table
  building and parameter search are charged like the search itself. A one-off
  preprocessing run can be counted exactly when the program is deterministic; otherwise
  use a program-enforced limit.
- **Coarse units.** If you count in a coarser unit (Wasm instructions, statements), price
  it at a cap valid for every operation class your source can execute in that unit.
- **Random words.** A word drawn from the randomness source costs 0. Pricing random-word
  work inside a K-priced aggregate is allowed and conservative; separating it only lowers
  the price. A pseudorandom generator or hash that produces the words is charged as the
  computation it executes.
- **Not charged.** Reporting, diagnostics, test harnesses and evidence analysis outside
  the attack.

## Strict rules

The accounting review applies these literally.

- **System calls and host I/O need an exhibited, capped body.** A call into the host,
  an allocator, a formatter or any library body you do not show has no cap. Show the
  body in capped operations, or keep that work out of the charged attack.
- **A program-enforced limit needs an actual counter or stop.** `program_enforced_limit`
  is true only when the exhibited program itself halts, aborts or exits its loop at the
  stated bound. A limit that exists only in the proof's prose, an expectation or a
  "typically" is not program-enforced.
- **`count_basis` must be literally true on every halt path.** `exact` means the count
  is the same on every path that can execute; `worst_case` and `program_enforced_limit`
  must bound every path, including early exits, failures and defensive halts.
- **No sample scaling.** A count may not come from scaling a measured run's operation
  mix or histogram up to the bound. Measurements can support only a total-work premise
  that the proof itself establishes.
- **No balanced shifts without a coupled proof.** Moving work from a costly category
  into a cheaper one, even with matching totals, needs a proof that couples the two
  counts to the same events. A cheap count that is subtracted from a total must be
  exact or a proven lower bound.
- **Unsupported accounting is rejected.** The reviewer never repairs a ledger. A
  rejection is final for that submission; fix the ledger and submit again.

## Ledger format

An excerpt of the worked example (first category, first citation only):

```json
{
  "schema_version": "hashsmash-gate-ledger-v2",
  "target_id": "sha3-256-r13",
  "memory_log2_bytes": "20",
  "categories": [
    {
      "id": "main_step_xor256",
      "description": "main step xor256",
      "count": {"op": "multiply", "args": [
        {"op": "literal", "value": "1406345520049800208543858999779393536"},
        {"op": "add", "args": [
          {"op": "multiply", "args": [{"op": "literal", "value": "1"}, {"op": "literal", "value": "1804"}]},
          {"op": "multiply", "args": [{"op": "literal", "value": "6"}, {"op": "literal", "value": "5191"}]},
          {"op": "multiply", "args": [{"op": "literal", "value": "5"}, {"op": "literal", "value": "5191"}]},
          {"op": "multiply", "args": [{"op": "literal", "value": "1"}, {"op": "literal", "value": "256"}]}]}]},
      "count_basis": "worst_case",
      "cap": {"table": "old_word_ram_primitive_caps", "name": "xor256", "width": null, "value": 256},
      "citations": [{"line": 66, "text_sha256": "4d101407b4e682c3825de38e2d24b8346bded077594949453cc96a2b9e4c159d"}]
    }
  ],
  "target_compressions": {"count": {"op": "literal", "value": "0"}, "citations": []},
  "direct_gate_components": [],
  "totals": {"absolute_gate_work_bound": "29858573074562188465330795345950167781116570", "time_log2": "128.198258398775"}
}
```

- Expressions use `literal` (a canonical decimal string), `add`, `multiply`,
  `subtract` (two arguments, never negative), `ceil_div` and `ceil_power_of_two`
  (decimal exponent at most 4096). Values are capped at 2^4096.
- `count_basis` is `exact`, `worst_case`, `program_enforced_limit` or `lower_bound`.
- Every category and direct component cites at least one proof line. A citation is the
  1-based line number in `proof.md` and the SHA-256 of that line's exact text without
  its newline. `target_compressions` may have empty citations only when its count is 0.
- `totals` must equal the engine output.

The complete worked example is
[examples/sha3-256-r13-gate-ledger-example.json](./examples/sha3-256-r13-gate-ledger-example.json).
It is the verified accounting of an accepted SHA3-256 r13 submission (`dad704b9`),
converted to this format. It has 34 categories. The search loop's word operations are
priced at their own primitive caps: exact per-step XOR/AND/OR, loads, stores, adds,
compares and branches, times the program's limits. The rare paths and loop setup are
neutral-K aggregates.

Its preprocessing is two exhibited, freestanding, integer-only C programs (no libc, no
floating point; memcpy/memset are byte loops in the source). Each is priced at the
largest 64-bit integer operator cap, 50099:
- `gen 512`: 513·2^32 + 512·2^10 operations, bounded by the program;
- the generator: at most 2^34 executed WebAssembly instructions of its deterministic run.

Its B is 29,858,573,074,562,188,465,330,795,345,950,167,781,116,570 gates and its
`time_log2` is 128.198258398775 at memory 2^20 bytes. The example cites the lines of that
submission's own proof, so the citations are valid only against that proof.

## What the accounting review checks

The existing validity review is unchanged. After it passes, an accounting reviewer
(GPT-5.6 Sol, through the organizer's configured OpenAI or Amazon Bedrock provider) checks the ledger against your proof and program text:

- each count re-extracted from the cited lines; a count larger than needed is
  accepted;
- each category's operation kinds against its cap: a cheap category must contain no
  costlier operation kind;
- expensive counts must be worst-case or program-enforced limits, never expected
  values; a cheap count subtracted from a total or remainder must be exact or a proven
  lower bound;
- no count obtained by scaling a measured sample's operation mix;
- coverage of all charged work: setup and preprocessing, failed and restarted trials,
  recovery, amplification and overshoot;
- floating-point, hash and library work priced by the rules above. Uncapped library
  work is a rejection; random-word work in a K aggregate is not.

After the review, the host applies one deterministic cross-check. If the reviewer
accepted but reported an `extracted_count` above the ledger count for any category whose
`count_basis` is not `lower_bound`, or for the target compressions, the result becomes
a reject with a blocking finding. The reviewer's own count then shows that the ledger
understates work. The host never edits the ledger or the count; the original judge
verdict is kept in the accounting dossier as `judge_verdict`.

During the unchanged validity review, every lane uses the gate-aware common rules
[`paired-common-v2`](../judge/prompts/paired-common-v2.md), and the cost lane uses
[`lane-cost-v2`](../judge/prompts/lane-cost-v2.md). They review the algorithm, success
probability, memory, preprocessing and heuristics, and the cost structure in canonical
complete-hash equivalents. They flag gross cost-structure problems and leave exact
ledger pricing to the engine and accounting review.

## Outcomes

| Situation | Result |
| --- | --- |
| Engine failure (schema, cap identity, citation hash, arithmetic, claim mismatch) | Rejected at intake, with the engine error |
| Malformed ledger or claim (wrong types, unknown values, nesting beyond the parser limit) | Rejected at intake, with the reason; never a crash or retry |
| Validity review fails | Rejected, as before |
| Accounting review rejects | Rejected, with the reviewer's blocking findings |
| Accounting review accepts, but its own extracted count exceeds the ledger count (host cross-check) | Rejected, with a deterministic `count` finding naming the item |
| Accounting review accepts | Valid, scored with the engine result, including a valid but loose ledger |
| Valid submission with no claimed score, such as a validity-only evaluation | Valid but unscored |

Nobody edits your ledger: a rejection is final for that submission. Fix the ledger
and submit again.
