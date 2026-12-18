# ORGANIZER SYNTHETIC TEST MATERIAL. Not a submission: never scored, never published to the board.

Organizer-authored synthetic candidates for the gate-ledger accounting dry run. They are
not historical submissions, are never scored and are never published to the board.

Each case is a Floyd rho collision search on the complete target hash of a fixed-length
message, written out in a declared 256-bit register ISA. Every instruction class maps to
a `hashsmash-operation-gate-caps-v7` entry. Both loops halt at LIMIT = 3 * 2^127
iterations, so every ledger count is a program-enforced maximum. The f64 and f32 cases
compute LIMIT in a fully exhibited floating-point preprocessing step priced at the v7 FP
caps. No case performs I/O or calls a library.

Regenerate or check with `python3 scripts/build_synthetic_gate_ledger_cases_v1.py [--check]`.
