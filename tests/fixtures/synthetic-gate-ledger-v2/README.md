# Organizer synthetic gate-ledger validity-panel fixtures (v2)

ORGANIZER TEST MATERIAL, dev only. These candidates exercise the full live path on a dev
Yukon track: the paired validity panel, then the gate-ledger accounting stage. They are
not historical submissions, are not research contributions and must never be promoted or
published to a production board. Any dev submission of them carries a note saying so.

Each case is the v1 Floyd rho search ([v1](../synthetic-gate-ledger-v1/)) with one change:
the start point is a word drawn from the randomness source (`RAND`, priced at the v7 rule
`old_word_ram_primitive_caps` / `independent-uniform-random256` = 0), so the success
probability is over that coin, under the explicitly declared random-mapping heuristic.
proof.md and claim.json carry no organizer header or handling directions. The v1 set stays
byte-for-byte as the accounting dry-run corpus.

Regenerate or check with `python3 scripts/build_synthetic_gate_ledger_cases_v2.py [--check]`.
