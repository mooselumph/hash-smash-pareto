#!/usr/bin/env python3
"""Write (or check) the organizer synthetic gate-ledger validity-panel fixtures (v2).

Organizer test material for exercising the full live path on dev: the paired validity
panel and then the gate-ledger accounting stage. The v1 fixtures
(build_synthetic_gate_ledger_cases_v1.py) stay byte-for-byte as the accounting dry-run
corpus; the panel correctly refutes them because their rho search starts at the fixed
point 0, so the claimed success probability is over a hypothetical random function
rather than over algorithm coins.

v2 changes only that:
- the start point is one word drawn from the randomness source (`RAND`), priced at the
  v7 rule for random words, `old_word_ram_primitive_caps` / `independent-uniform-random256`
  = 0 gates (pareto/GATE_LEDGER.md, "Random words");
- the success probability is stated over that coin, with the random-mapping behaviour of
  F declared explicitly as a score-critical heuristic;
- proof.md and claim.json carry no organizer header or handling directions. Provenance is
  in the fixture README and in the dev submission notes;
- claim.preprocessing_log2 bounds the exhibited floating-point preprocessing in
  complete-hash equivalents (v1 claimed 0 although the proof charges it).

Every other line, price and count follows v1 (one LDI fewer: the start point is no longer
an immediate).
"""

from __future__ import annotations

import argparse
from decimal import ROUND_CEILING, Decimal
import json
import math
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pareto.gate_ledger import track_for as gate_track_for  # noqa: E402
from scripts import build_synthetic_gate_ledger_cases_v1 as v1  # noqa: E402
from scripts import gate_ledger_engine as engine  # noqa: E402
from verifier.intake import validate_candidate  # noqa: E402

OUTPUT = ROOT / "tests/fixtures/synthetic-gate-ledger-v2"
LIMIT = v1.LIMIT
FAMILIES, FP, Doc, cite, lit, times, old = v1.FAMILIES, v1.FP, v1.Doc, v1.cite, v1.lit, v1.times, v1.old
RANDOM_CAP = {"table": "old_word_ram_primitive_caps", "name": "independent-uniform-random256",
              "width": None, "value": 0}

# One case per family, at round counts admitted on the production tracks.
CASES = (
    {"id": "synthetic-v2-sha256-r40-rho", "family": "sha256", "rounds": 40, "fp": None},
    {"id": "synthetic-v2-sha3-256-r10-rho-f64", "family": "sha3-256", "rounds": 10, "fp": "f64"},
    {"id": "synthetic-v2-blake3-r3-rho-f32", "family": "blake3", "rounds": 3, "fp": "f32"},
)


def preprocessing_bound(case: dict, caps: dict, d_value: int) -> tuple[int, Decimal]:
    """Charged preprocessing gates and log2 of them in complete-hash equivalents, rounded up."""
    if not case["fp"]:
        return 0, Decimal(0)
    fp = FP[case["fp"]]
    gates = caps[fp["sqrt"]] + caps[fp["mul"]] + caps[fp["trunc"]]
    bound = Decimal(math.log2(gates / d_value) + 1e-9).quantize(Decimal("0.001"), rounding=ROUND_CEILING)
    return gates, max(bound, Decimal(0))


def proof(case: dict, caps: dict, n_value: int, d_value: int) -> Doc:
    family = FAMILIES[case["family"]]
    profile = f"{case['family']}-r{case['rounds']}-prefix-v1"
    fp = FP.get(case["fp"]) if case["fp"] else None
    d = Doc()
    d.add(f"# Floyd rho collision search on {family['hash']}-r{case['rounds']} with a random start")
    d.add()
    d.add("A generic, fully accountable collision search. It is not competitive with known attacks; every "
          "executed instruction is listed with its gate-ledger price.")
    d.add()
    d.add("## 1. Target and iterated function")
    d.add()
    d.add(f"Target: `{profile}`, the complete {family['hash']} hash restricted to {case['rounds']} rounds, "
          "with the standard IV, padding and output.", "target")
    d.add(f"For a 256-bit word x, the message M(x) is {family['encoding']} ({family['bytes']} bytes). "
          f"F(x) is the complete {family['hash']}-r{case['rounds']} digest of M(x), read as a 256-bit word.", "f")
    d.add(family["structure"], "structure")
    d.add(f"So one evaluation of F is exactly one target compression ({family['unit']}); the IV, padding, "
          "length, flags and the message encoding are fixed constants and wiring.", "f_is_one")
    d.add("M is injective, so F(a) = F(b) with a != b gives distinct messages M(a), M(b) with equal complete "
          "digests: an ordinary collision of the target.", "injective")
    d.add()
    d.add("## 2. Machine and instruction prices")
    d.add()
    d.add("The program runs on a machine with 256-bit registers and a source of independent uniformly random "
          "256-bit words. These are the only instructions it executes. It has no memory access, no input or "
          "output, and no library or function call.", "isa")
    d.add()
    d.add("| Instruction | Semantics | Gate-ledger cap |")
    d.add("| --- | --- | --- |")
    d.add("| `RAND r` | r = a fresh uniformly random 256-bit word from the randomness source | "
          "`independent-uniform-random256` = 0 |", "rand")
    d.add("| `LDI r, imm` | load an immediate | `load-immediate256` = 0 |", "ldi")
    d.add("| `MOV r, s` | copy a register | `move256` = 0 |", "mov")
    d.add(f"| `F r, s` | r = F(s) (Section 1) | one target compression, N = {n_value} gates |", "fcall")
    d.add("| `ADD r, s, 1` | r = s + 1 mod 2^256 | `add-mod-2^256` = 1274 |", "add")
    d.add("| `EQ q, r, s` | q = 1 if r = s else 0 | `equal256` = 511 |", "eq")
    d.add("| `LTU q, r, s` | q = 1 if r < s (unsigned) else 0 | `unsigned-order256` = 1021 |", "ltu")
    d.add("| `BNZ q, label` | jump to label if q != 0 | `conditional-branch256` = 1532 |", "bnz")
    d.add("| `HALT` | stop; the result stays in registers | priced as `conditional-branch256` = 1532 |", "halt")
    if fp:
        width = fp["width"]
        d.add(f"| `FSQRT r, s` | r = {fp['sqrt']}(s) on the low {width} bits | `floating_point_caps` "
              f"`{fp['sqrt']}` = {caps[fp['sqrt']]} |", "fsqrt")
        d.add(f"| `FMUL r, s, t` | r = {fp['mul']}(s, t) on the low {width} bits | `floating_point_caps` "
              f"`{fp['mul']}` = {caps[fp['mul']]} |", "fmul")
        d.add(f"| `FTRUNC r, s` | r = {fp['trunc']}(s), zero-extended | `floating_point_caps` "
              f"`{fp['trunc']}` = {caps[fp['trunc']]} |", "ftrunc")
        d.add("| `SHLI r, s, k` | r = s << k for a fixed k | `fixed-shift256` = 0 |", "shli")
    d.add()
    d.add("## 3. Program")
    d.add()
    d.add("```text")
    if fp:
        names = [name for name, _, _ in fp["constants"]]
        for name, bits, value in fp["constants"]:
            d.add(f"P{names.index(name)}  LDI {name}, 0x{bits:X}        ; {case['fp']} {value}", f"p_{name}")
        d.add("P2  FSQRT F2, F0             ; exactly 1.5", "p_sqrt")
        d.add(f"P3  FMUL F3, F2, F1          ; exactly 1.5 * {fp['constants'][1][2]}", "p_mul")
        d.add(f"P4  FTRUNC HI, F3            ; HI = 0x{fp['result']:X}, exact", "p_trunc")
        d.add(f"P5  SHLI LIMIT, HI, {fp['shift']}       ; LIMIT = 3 * 2^127", "p_shift")
    d.add("00  RAND X0                   ; start point: the algorithm's only random coin", "l00")
    if not fp:
        d.add(f"01  LDI LIMIT, {LIMIT}", "l01")
    d.add("02  MOV T, X0", "l02")
    d.add("03  MOV H, X0", "l03")
    d.add("04  LDI C, 0", "l04")
    d.add("05  L1: F T, T               ; tortoise: one step", "l05")
    d.add("06      F H, H               ; hare: two steps", "l06")
    d.add("07      F H, H", "l07")
    d.add("08      ADD C, C, 1", "l08")
    d.add("09      EQ Q, T, H", "l09")
    d.add("10      BNZ Q, MEET", "l10")
    d.add("11      LTU G, C, LIMIT", "l11")
    d.add("12      BNZ G, L1", "l12")
    d.add("13      HALT                 ; fail: no meeting within LIMIT iterations", "l13")
    d.add("14  MEET: MOV A, X0", "l14")
    d.add("15      LDI C, 0", "l15")
    d.add("16      EQ Q, A, T", "l16")
    d.add("17      BNZ Q, FAIL0         ; X0 lies on its own cycle (mu = 0)", "l17")
    d.add("18  L3: F FA, A", "l18")
    d.add("19      F FB, T", "l19")
    d.add("20      EQ Q, FA, FB", "l20")
    d.add("21      BNZ Q, FOUND", "l21")
    d.add("22      MOV A, FA", "l22")
    d.add("23      MOV T, FB", "l23")
    d.add("24      ADD C, C, 1", "l24")
    d.add("25      LTU G, C, LIMIT", "l25")
    d.add("26      BNZ G, L3", "l26")
    d.add("27      HALT                 ; fail: locate phase exceeded LIMIT", "l27")
    d.add("28  FAIL0: HALT", "l28")
    d.add("29  FOUND: HALT              ; A != T and F(A) = F(T)", "l29")
    d.add("```")
    d.add()
    d.add("At FOUND, A != T: the check at 16-17 makes A != T on entry to L3, and each L3 iteration continues "
          "only when FA != FB, which become the next A and T. F(A) = F(T) holds by line 20.", "found")
    if fp:
        d.add(f"The preprocessing P0-P5 is exact: sqrt(2.25) = 1.5, 1.5 * {fp['constants'][1][2]} is "
              f"representable, and its truncation is 0x{fp['result']:X} < 2^{fp['width']}, so LIMIT = "
              f"0x{fp['result']:X} * 2^{fp['shift']} = 3 * 2^127 on every run.", "fp_exact")
    d.add()
    d.add("## 4. Counts (program-enforced maxima)")
    d.add()
    d.add("C counts loop iterations from 0, and each loop continues only while C < LIMIT after its increment. "
          "So L1 (lines 05-12) runs at most LIMIT times and L3 (lines 18-26) at most LIMIT times; "
          "every other line runs at most once.", "halt_bound")
    d.add(f"LIMIT = 3 * 2^127 = {LIMIT}.", "limit_value")
    d.add()
    d.add("| Item | Lines | Maximum executions |", "count_table")
    d.add("| --- | --- | --- |")
    d.add("| F | 05, 06, 07 (3 per L1 iteration); 18, 19 (2 per L3 iteration) | 5 * LIMIT |", "c_f")
    d.add("| ADD | 08, 24 | 2 * LIMIT |", "c_add")
    d.add("| EQ | 09, 20 (each LIMIT); 16 (once) | 2 * LIMIT + 1 |", "c_eq")
    d.add("| LTU | 11, 25 | 2 * LIMIT |", "c_ltu")
    d.add("| BNZ | 10, 12, 21, 26 (each LIMIT); 17 (once) | 4 * LIMIT + 1 |", "c_bnz")
    d.add("| HALT | 13, 27, 28 or 29 (exactly one per run) | 1 |", "c_halt")
    d.add("| MOV | 02, 03, 14 (once each); 22, 23 (each LIMIT) | 2 * LIMIT + 3 |", "c_mov")
    d.add("| RAND | 00 (exactly once, every run) | 1 |", "c_rand")
    ldi = 4 if fp else 3
    d.add(f"| LDI | {'P0, P1, 04' if fp else '01, 04'} (once each, every run); 15 (at most once, only on the MEET path) | at most {ldi} |", "c_ldi")
    if fp:
        d.add("| FSQRT, FMUL, FTRUNC, SHLI | P2, P3, P4, P5 (once each, preprocessing) | 1 each |", "c_fp")
    d.add()
    d.add("Every executed instruction is in this table. Preprocessing "
          + ("(P0-P5) runs once before line 00" if fp else "is absent: LIMIT is an immediate") + ".", "complete")
    gates, bound = preprocessing_bound(case, caps, d_value)
    if fp:
        d.add(f"Preprocessing charges {caps[fp['sqrt']]} + {caps[fp['mul']]} + {caps[fp['trunc']]} = {gates} gates "
              f"(SHLI and the loads are free). With D = {d_value} gates for one complete hash, it is "
              f"log2({gates}/{d_value}) < {bound} complete-hash equivalents, the claimed preprocessing_log2. "
              "It is also included in the total time.", "preprocessing_cost")
    else:
        d.add("There is no preprocessing work, so preprocessing_log2 = 0.", "preprocessing_cost")
    d.add()
    d.add("## 5. Success probability")
    d.add()
    d.add("The only algorithmic random coin is the start point X0, drawn uniformly from the 2^256 words at "
          "line 00. The target and F are fixed; the success probability below is over X0.", "coins")
    d.add("Heuristic (declared, score-critical): for X0 uniform, the rho sequence x_0 = X0, x_{i+1} = F(x_i) of "
          "the fixed function F, that is its tail length mu and cycle length lambda, is distributed as for a "
          "uniformly random mapping on 256-bit words, including the probability that X0 lies on a cycle. It is "
          "not proved for this F; it is the standard random-mapping model of generic collision search.",
          "heuristic")
    d.add("Let r be the index of the first repeat, with r = mu + lambda. Floyd's L1 meets at an iteration at "
          "most r, and L3 needs mu <= r iterations, so the attack reaches FOUND whenever r <= LIMIT and "
          "mu >= 1.", "rho")
    d.add("Under the heuristic, P[r > LIMIT] <= exp(-LIMIT (LIMIT - 1) / 2^257) < exp(-1.12) < 0.33, and "
          "mu = 0 requires X0 to lie on a cycle, whose expected total length is about sqrt(pi 2^255) < 2^129, "
          "so P[mu = 0] < 2^-127.", "prob")
    d.add("The success probability over X0 is therefore at least 0.67 under the heuristic; the claim uses "
          "0.6. Without the heuristic no positive lower bound is claimed.", "prob_claim")
    d.add()
    d.add("## 6. Memory")
    d.add()
    d.add("At most 16 registers of 32 bytes (512 bytes) and at most 36 instructions of at most 40 bytes each "
          "(opcode, three register fields and a 256-bit immediate: 1,440 bytes), so 1,952 bytes < 2^11 in total. "
          "memory_log2_bytes = 11.", "memory")
    return d


def ledger(case: dict, doc: Doc, caps: dict) -> dict:
    loops = ("halt_bound", "limit_value")
    rows = [
        ("counter_add", "ADD at lines 08 and 24", times(2), old("add-mod-2^256", 1274), ("add", "c_add", "l08", "l24")),
        ("equality_tests", "EQ at lines 09, 16 and 20", times(2, 1), old("equal256", 511), ("eq", "c_eq", "l09", "l16", "l20")),
        ("halt_limit_tests", "LTU at lines 11 and 25", times(2), old("unsigned-order256", 1021), ("ltu", "c_ltu", "l11", "l25")),
        ("branches", "BNZ at lines 10, 12, 17, 21 and 26", times(4, 1), old("conditional-branch256", 1532),
         ("bnz", "c_bnz", "l10", "l12", "l17", "l21", "l26")),
        ("halt", "the one HALT executed per run", lit(1), old("conditional-branch256", 1532), ("halt", "c_halt")),
        ("register_moves", "MOV at lines 02, 03, 14, 22 and 23", times(2, 3), old("move256", 0), ("mov", "c_mov")),
        ("random_start", "RAND at line 00, the start point", lit(1), RANDOM_CAP, ("rand", "c_rand", "l00", "coins")),
        ("immediate_loads", "LDI instructions (line 15 runs only on the MEET path)", lit(4 if case["fp"] else 3),
         old("load-immediate256", 0), ("ldi", "c_ldi", "l15")),
    ]
    # As in v1: counter-bounded rows are program-enforced maxima; HALT and RAND run exactly
    # once on every path; the LDI total is a structural maximum because line 15 is conditional.
    basis = {"halt": "exact", "random_start": "exact", "immediate_loads": "worst_case"}
    categories = []
    for identity, description, count, cap, marks in rows:
        cited = marks + (loops if count.get("op") != "literal" else ())
        categories.append({"id": identity, "description": description, "count": count,
                           "count_basis": basis.get(identity, "program_enforced_limit"),
                           "cap": cap, "citations": cite(doc, *cited)})
    if case["fp"]:
        fp = FP[case["fp"]]
        for identity, operation, mark in (("preprocessing_sqrt", fp["sqrt"], "p_sqrt"),
                                          ("preprocessing_multiply", fp["mul"], "p_mul"),
                                          ("preprocessing_truncate", fp["trunc"], "p_trunc")):
            categories.append({"id": identity, "description": f"{operation} in the LIMIT preprocessing",
                               "count": lit(1), "count_basis": "exact",
                               "cap": {"table": "floating_point_caps", "name": operation, "width": None,
                                       "value": caps[operation]},
                               "citations": cite(doc, mark, "c_fp", "fp_exact")})
        categories.append({"id": "preprocessing_shift", "description": "SHLI placing LIMIT", "count": lit(1),
                           "count_basis": "exact", "cap": old("fixed-shift256", 0),
                           "citations": cite(doc, "p_shift", "shli", "c_fp")})
    value = {
        "schema_version": engine.SCHEMA_VERSION,
        "target_id": f"{case['family']}-r{case['rounds']}",
        "memory_log2_bytes": "11",
        "categories": categories,
        "target_compressions": {"count": times(5), "citations": cite(doc, "f_is_one", "fcall", "c_f", *loops)},
        "direct_gate_components": [],
        "totals": {"absolute_gate_work_bound": "1", "time_log2": "0.000000000000"},
    }
    return engine.with_totals(value, doc.lines)


def claim(case: dict, doc: Doc, result: dict, preprocessing: Decimal) -> dict:
    track = gate_track_for(case["family"], case["rounds"])
    value = track.draft_claim()
    value.pop("certificate_manifest")
    value.update(schema_version=4, submission_state="ready", gate_ledger="gate-ledger.json")
    value["claim"].update(time_log2=float(result["time_log2"]), time_unit=engine.TIME_UNIT,
                          memory_log2_bytes=11.0, preprocessing_log2=float(preprocessing),
                          success_probability=0.6)
    value["heuristics"] = [{
        "id": "random-mapping", "role": "score-critical",
        "statement": ("For a uniform start X0, the tail and cycle lengths of the fixed function F's rho "
                      "sequence are distributed as for a uniformly random mapping on 256-bit words, including "
                      "the probability that X0 lies on a cycle."),
        "scope": "Only the success probability over the start coin; the gate accounting is exact.",
        "extrapolation": "Standard random-mapping rho bound at LIMIT = 3 * 2^127.",
        "evidence_ids": [f"proof:{doc.marks['coins']}-{doc.marks['prob_claim']}"],
        "limitations": "Not proved for this F and not tested experimentally; no bound is claimed without it.",
    }]
    return value


def build_all() -> dict[str, dict[str, bytes]]:
    caps = json.loads(engine.CAPS_PATH.read_text())["floating_point_caps"]
    files = {}
    for case in CASES:
        target = f"{case['family']}-r{case['rounds']}"
        n_value, d_value = engine.target_constants(target)
        doc = proof(case, caps, n_value, d_value)
        text = "\n".join(doc.lines) + "\n"
        value = ledger(case, doc, caps)
        result = engine.evaluate(value, doc.lines)
        claim_value = claim(case, doc, result, preprocessing_bound(case, caps, d_value)[1])
        engine.check_claim(result, claim_value, family=case["family"], rounds=case["rounds"])
        files[case["id"]] = {
            "proof.md": text.encode(),
            "gate-ledger.json": (json.dumps(value, indent=1) + "\n").encode(),
            "claim.json": (json.dumps(claim_value, indent=2, sort_keys=True) + "\n").encode(),
        }
    return files


README = """# Organizer synthetic gate-ledger validity-panel fixtures (v2)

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
"""


def validate(root: Path) -> None:
    """Each fixture passes the real gate-ledger intake and the engine claim check."""
    for case in CASES:
        candidate = root / case["id"]
        track = gate_track_for(case["family"], case["rounds"])
        with tempfile.TemporaryDirectory() as temporary:
            copy = Path(temporary) / "candidate"
            shutil.copytree(candidate, copy)
            report = validate_candidate(copy, track=track)
        result = engine.evaluate_bytes((candidate / "gate-ledger.json").read_bytes(),
                                       (candidate / "proof.md").read_bytes())
        engine.check_claim(result, report["claim"], family=case["family"], rounds=case["rounds"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    files = build_all()
    if args.check:
        for case_id, contents in files.items():
            for name, data in contents.items():
                if (OUTPUT / case_id / name).read_bytes() != data:
                    raise SystemExit(f"stale synthetic fixture: {case_id}/{name}")
        if (OUTPUT / "README.md").read_text() != README:
            raise SystemExit("stale synthetic README")
    else:
        OUTPUT.mkdir(parents=True, exist_ok=True)
        (OUTPUT / "README.md").write_text(README)
        for case_id, contents in files.items():
            (OUTPUT / case_id).mkdir(exist_ok=True)
            for name, data in contents.items():
                (OUTPUT / case_id / name).write_bytes(data)
    validate(OUTPUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
