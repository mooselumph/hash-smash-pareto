# Operation gate caps v7

`scoring-policies/hashsmash-operation-gate-caps-v7.json` is v6 plus verified
floating-point and hash caps. Every v6 section is carried over unchanged; the generator
checks this against the committed v6 file. Gate-ledger scoring
([pareto/GATE_LEDGER.md](../pareto/GATE_LEDGER.md)) reads its caps from v7. v6 and
every earlier table stay byte-for-byte, because paid artifacts bind them.

## Floating point

`scripts/counted_float_lowering_v7.py` contains one straight-line program per IEEE-754
binary32/binary64 operation. It uses the same counted-program method as the v6
comparison caps:

- **Primitives.** Every operation uses only the published integer primitives at fixed
  widths: `integer_caps_by_width` (and/or/xor, add/sub, equal, unsigned and signed
  compare, select, variable shifts at power-of-two widths, clz) and the v6 full-product
  construction. Each invocation adds that primitive's cap to a counter, and the
  published cap is the counter's total. Fixed field extraction, concatenation, constant
  shifts and complements are wiring, at cap 0, as in v6.
- **No data-dependent control.** Values are tainted `Word` objects. Any Python truth
  test, comparison, indexing or arithmetic on them raises, so a program cannot branch on
  data; all choices go through charged selects. The verifier also asserts that the full
  charged trace (operation, width, cap) is identical for every input vector. That makes
  each cap path-independent by construction and by test.
- **Semantics.**
  - Round to nearest, ties to even.
  - Subnormal inputs and outputs, signed zeros and infinities.
  - Wasm `min`/`max` NaN and signed-zero rules.
  - Trapping and saturating float-to-integer conversions.
  - NaN rule, guaranteed and tested exactly: every NaN result is the positive
    canonical NaN. That is a canonical NaN, so it is valid for every input under Wasm's
    NaN propagation.
  - abs, neg, copysign and reinterpret are the bitwise v6 programs.
- **Oracle.** The same program objects run against an exact-rational reference
  (`fractions.Fraction`, with correctly rounded square roots from exact integer
  square roots).
  - f64 add, sub, mul, div, sqrt and fma are cross-checked against host IEEE
    arithmetic (`math.fma`).
  - f32 add, sub, mul, div and sqrt are cross-checked against numpy float32.
  - numpy is never the only oracle.
- **Vectors.** Each operation is checked on:
  - an edge set: every special value of both signs, boundary exponents, ulp
    neighbours, ties, integer-conversion boundaries, and every special pair or triple;
  - 20,000 random vectors biased toward exponent extremes, cancellation, alignment
    edges and near-exact fma cancellations.

  The final run checked 50 operations on 1,044,892 vectors with zero mismatches and
  identical traces. Its receipt is in thread storage
  (`fp-caps-verification-20000-v2.jsonl`). Sensitivity tests confirm that the verifier
  catches a dropped sticky bit and a lost zero sign.

Caps (gates):

| Operation | f32 | f64 |
| --- | ---: | ---: |
| add, sub | 9548 | 20145 |
| mul | 8932 | 28229 |
| div | 14831 | 50297 |
| sqrt | 15710 | 50732 |
| fma | 25104 | 63270 |
| min, max | 746 | 1468 |
| ceil, floor | 1688 | 3363 |
| trunc | 1590 | 3169 |
| nearest | 2098 | 4189 |
| comparisons (v6) | 649 | 1289 |
| abs, neg / copysign (v6) | 32 / 96 | 64 / 192 |

Conversions:

| Conversion | Gates |
| --- | ---: |
| promote f32→f64 | 6232 |
| demote f64→f32 | 5573 |
| f32.convert_i32_s/u | 3136 / 2886 |
| f32.convert_i64_s/u | 5781 / 5275 |
| f64.convert_i32_s/u | 6001 / 5751 |
| f64.convert_i64_s/u | 6321 / 5815 |
| i32.trunc_f32_s/u | 2163 / 1913 |
| i32.trunc_f64_s/u | 4089 / 3839 |
| i64.trunc_f32_s/u | 4533 / 4027 |
| i64.trunc_f64_s/u | 4345 / 3839 |
| i32.trunc_sat_f32_s/u | 2451 / 2201 |
| i32.trunc_sat_f64_s/u | 4377 / 4127 |
| i64.trunc_sat_f32_s/u | 5109 / 4603 |
| i64.trunc_sat_f64_s/u | 4921 / 4415 |
| reinterpret | 0 |

No Wasm numeric float instruction is left uncapped. Library math (log, exp, pow,
trigonometry), parsing and formatting have no cap.

## Hashes

`scripts/reference_library_hash_gate_caps_v1.py` builds each circuit with every input
variable and checks it on random vectors against the organizer reference
implementation:

| Entry | Gates | Circuit |
| --- | ---: | --- |
| `sha256-compression` | 115276 | 64-round compression with feed-forward; equals the verified r64 numerator generator |
| `keccak-f1600-permutation` | 153600 | 24-round permutation; equals the verified numerator generator |
| `blake3-compression` | 59115 | 7-round compression with variable chaining value, block, 64-bit counter, length and flags, all 16 output words |

Each entry's `library_rule` converts an n-byte library hash into calls. Other library
functions (sorting, I/O, allocation, other hashes) have no cap and need an exhibited
body.

## Regenerate and check

```text
python3 scripts/reference_operation_gate_caps_v7.py --check
python3 scripts/reference_operation_gate_caps_v7.py --write
python3 scripts/counted_float_lowering_v7.py --vectors 20000
python3 scripts/reference_library_hash_gate_caps_v1.py
python3 -m unittest tests.test_counted_float_lowering_v7
```

`--check` verifies the v6 carry-over, re-runs the FP programs on a vector set and the
hash circuits, and compares the result with the committed file.
