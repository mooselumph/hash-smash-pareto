# Boolean-gate accounting and canonical references

Once the gate-ledger switch is activated ([activation](./ACTIVATION.md)), SHA-256,
SHA3-256 and BLAKE3 Pareto scores use the public
[`collision-gates-v2`](../cost-models/collision-gates-v2.json) model. Until then the
live manifest keeps `collision-frontier-v5` target compressions. Orchard continues to
use `orchard-field-ram-v2` and `hashsmash-orchard-tm-v1`.

## Gate basis

Each two-input AND or XOR costs one gate. NOT is a complemented wire and costs
zero. Constants, wiring, fanout and fixed bit permutations also cost zero.
Exact identities involving fixed values are propagated, and gates outside the
256-bit digest output cone are removed. The deterministic reference generator
does not perform cross-expression common-subexpression elimination.

An attack must count its actual Boolean circuit under the same basis. Fixed
padding, constants or state may be propagated only when they are fixed in that
attack phase. A canonical reference count does not make an arbitrary internal
compression, variable chaining state, different message layout, lookup,
preprocessing step or collision check cost one unit.

## Canonical complete-hash workloads

Every reference accepts an arbitrary 32-byte message, so each input family
contains 2²⁵⁶ messages. The selected prefix round count applies everywhere the
target profile requires it.

| Family | Workload ID | Exact complete hash |
| --- | --- | --- |
| SHA-256 | `sha256-32-byte-complete-hash-v1` | One standard padded block from the standard fixed IV, fixed round constants propagated, full feed-forward, all 256 digest bits. |
| SHA3-256 | `sha3-256-32-byte-complete-hash-v1` | One SHA3-256 rate block from the all-zero state, fixed `0x06` suffix and `pad10*1`, first 256 standard squeeze bits. |
| BLAKE3 | `blake3-32-byte-complete-hash-v1` | One unkeyed single-block/single-chunk root compression, standard IV, counter zero, block length 32, zero-filled unused words, `CHUNK_START|CHUNK_END|ROOT`, first 256 output bits. |

For target t with canonical gate count C(t), total charged work G is reported in
canonical complete-hash equivalents:

```text
T = G / C(t)
timeLog2 = log2(T)
```

The benchmark embeds:

```json
{
  "selected_reference": {
    "workloadId": "sha256-32-byte-complete-hash-v1",
    "targetId": "sha256-r39",
    "gateCount": 59073
  },
  "operation_weights": {
    "canonical_complete_hash": 1,
    "boolean_gate": 0.00001692820747211078
  }
}
```

Consumers must read `selected_reference.gateCount` and fail closed on a missing
or mismatched workload/target. They must not reconstruct the integer count from
the floating-point operation weight.


## Versioned numerator workloads and legacy conversion

V2 preserves the complete 32-byte canonical workloads and all 95 denominator
counts from v1. The paid-artifact-bound v1 model and policy remain unchanged.
V2 adds the organizer numerator workload
`blake3-64-byte-one-block-complete-hash-v1`, with r1-r7 costs 7,172; 15,588;
24,004; 32,420; 40,836; 49,252; and 57,668 gates. The independently audited
r3 value is exactly 24,004, while the r3 normalization denominator remains
20,308.

The model's finite `collision-frontier-v5-k6375-v1` entry supplies the old
word-RAM primitive caps and the neutral cap K = 6,375 that a gate ledger may cite
(see [gate-ledger scoring](./GATE_LEDGER.md)). Numerator workload costs price
matching attack calls; they never replace `selected_reference`.

## Reproduction and checks

Run:

```sh
python3 scripts/reference_gate_costs.py --check
python3 -m unittest tests.test_gate_ledger_activation
```

The generator constructs the circuits directly from organizer constants and
fixed target semantics; it never imports or executes participant code. Its
SHA-256/39 result is exactly 59,073 gates, matching the independently reconciled
32-byte complete-hash circuit. Tests evaluate selected generated circuits
against separate organizer hash implementations and require the generated
95-entry table to match the public model byte-for-value.

The SHA-256 reconciliation explains the reference denominator only. It does not
validate any separately asserted whole-attack gate bound. The SHA3-256 and
BLAKE3 reference workloads are organizer normalization conventions derived
analogously from their complete target semantics; they are not claims of
minimal Boolean circuit size.
