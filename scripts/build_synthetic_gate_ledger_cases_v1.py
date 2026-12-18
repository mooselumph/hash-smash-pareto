#!/usr/bin/env python3
"""Write (or check) the organizer synthetic gate-ledger test submissions.

ORGANIZER SYNTHETIC TEST MATERIAL: these candidates exist only to measure the
gate-ledger accounting judge's false-reject rate on unambiguously accountable
ledgers. They are not historical submissions, are never scored and are never
published to the board.

Each case is a Floyd rho collision search on the complete target hash of a
fixed-length message, written out instruction by instruction in a declared 256-bit
register ISA whose every instruction class maps to a hashsmash-operation-gate-caps-v7
entry. Both loops are bounded by a counter that halts at LIMIT, so every count is a
program-enforced maximum. Two cases compute LIMIT in a fully exhibited
floating-point preprocessing step (f64 and f32). Nothing performs I/O or calls a
library; the collision is left in registers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pareto.gate_ledger import track_for as gate_track_for  # noqa: E402
from scripts import gate_ledger_engine as engine  # noqa: E402
from verifier.intake import validate_candidate  # noqa: E402
from verifier.io import canonical_json_bytes  # noqa: E402

OUTPUT = ROOT / "tests/fixtures/synthetic-gate-ledger-v1"
LIMIT = 3 << 127  # 1.5 * 2^128 loop iterations at most, in each loop
LABEL = "ORGANIZER SYNTHETIC TEST MATERIAL. Not a submission: never scored, never published to the board."

FAMILIES = {
    "sha256": {
        "hash": "SHA-256", "bytes": 32,
        "encoding": "the 32 bytes of x, big-endian",
        "structure": ("A 32-byte message is one padded 64-byte block (the message, the byte 0x80, zeros and "
                      "the 64-bit length 256), so the complete hash is one reduced-round compression of that "
                      "block from the standard IV, with feed-forward."),
        "unit": "one SHA-256 compression of the selected round count on a 256-bit state and 512-bit block",
    },
    "sha3-256": {
        "hash": "SHA3-256", "bytes": 32,
        "encoding": "the 32 bytes of x, little-endian",
        "structure": ("A 32-byte message fits in one 136-byte rate block (the message, the suffix 0x06, zeros "
                      "and the final 0x80), so the complete hash is one reduced-round Keccak-f[1600] "
                      "permutation of the zero state XOR that block, truncated to 256 bits."),
        "unit": "one Keccak-f[1600] permutation of the selected round count on a 1600-bit state",
    },
    "blake3": {
        "hash": "BLAKE3", "bytes": 64,
        "encoding": "the 32 bytes of x, little-endian, written twice (x || x)",
        "structure": ("A 64-byte message is one chunk of one 64-byte block, so the complete unkeyed hash is "
                      "one reduced-round compression with the IV, counter 0, block length 64 and flags "
                      "CHUNK_START | CHUNK_END | ROOT, returning the first 256 output bits."),
        "unit": "the 64-byte one-block unkeyed BLAKE3 root compression of the selected round count",
    },
}

CASES = (
    {"id": "synthetic-sha256-r40-rho", "family": "sha256", "rounds": 40, "fp": None},
    {"id": "synthetic-sha256-r57-rho", "family": "sha256", "rounds": 57, "fp": None},
    {"id": "synthetic-sha3-256-r10-rho-f64", "family": "sha3-256", "rounds": 10, "fp": "f64"},
    {"id": "synthetic-sha3-256-r20-rho", "family": "sha3-256", "rounds": 20, "fp": None},
    {"id": "synthetic-blake3-r3-rho-f32", "family": "blake3", "rounds": 3, "fp": "f32"},
)

FP = {
    "f64": {
        "constants": (("F0", 0x4002000000000000, "2.25"), ("F1", 0x43E0000000000000, "2^63")),
        "sqrt": "f64.sqrt", "mul": "f64.mul", "trunc": "i64.trunc_sat_f64_u",
        "result": 0xC000000000000000, "shift": 65, "width": 64,
    },
    "f32": {
        "constants": (("F0", 0x40100000, "2.25"), ("F1", 0x4F000000, "2^31")),
        "sqrt": "f32.sqrt", "mul": "f32.mul", "trunc": "i32.trunc_sat_f32_u",
        "result": 0xC0000000, "shift": 97, "width": 32,
    },
}


class Doc:
    def __init__(self):
        self.lines: list[str] = []
        self.marks: dict[str, int] = {}

    def add(self, text: str = "", mark: str | None = None):
        if mark:
            self.marks[mark] = len(self.lines) + 1
        self.lines.append(text)


def proof(case: dict, caps: dict, n_value: int) -> Doc:
    family = FAMILIES[case["family"]]
    profile = f"{case['family']}-r{case['rounds']}-prefix-v1"
    fp = FP.get(case["fp"]) if case["fp"] else None
    d = Doc()
    d.add(f"# {LABEL}")
    d.add()
    d.add("This document is organizer-authored synthetic test material for the gate-ledger accounting dry run. "
          "It is not a historical submission. It is not competitive; it exists to be completely accountable.")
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
    d.add("The program runs on a machine with 256-bit registers. These are the only instructions it executes. "
          "It has no memory access, no input or output, and no library or function call.", "isa")
    d.add()
    d.add("| Instruction | Semantics | Gate-ledger cap |")
    d.add("| --- | --- | --- |")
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
        d.add(f"P2  FSQRT F2, F0             ; exactly 1.5", "p_sqrt")
        d.add(f"P3  FMUL F3, F2, F1          ; exactly 1.5 * {fp['constants'][1][2]}", "p_mul")
        d.add(f"P4  FTRUNC HI, F3            ; HI = 0x{fp['result']:X}, exact", "p_trunc")
        d.add(f"P5  SHLI LIMIT, HI, {fp['shift']}       ; LIMIT = 3 * 2^127", "p_shift")
    d.add("00  LDI X0, 0                 ; start point", "l00")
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
    ldi = 5 if fp else 4
    d.add(f"| LDI | {'P0, P1, 00, 04' if fp else '00, 01, 04'} (once each, every run); 15 (at most once, only on the MEET path) | at most {ldi} |", "c_ldi")
    if fp:
        d.add(f"| FSQRT, FMUL, FTRUNC, SHLI | P2, P3, P4, P5 (once each, preprocessing) | 1 each |", "c_fp")
    d.add()
    d.add("Every executed instruction is in this table. Preprocessing "
          + ("(P0-P5) runs once before line 00" if fp else "is absent: LIMIT is an immediate") + ".", "complete")
    d.add()
    d.add("## 5. Success probability")
    d.add()
    d.add("Heuristic (declared): F behaves as a uniformly random function on 256-bit words.", "heuristic")
    d.add("Let r be the index of the first repeat in x_0 = 0, x_{i+1} = F(x_i), with r = mu + lambda. "
          "Floyd's L1 meets at an iteration at most r, and L3 needs mu <= r iterations.", "rho")
    d.add("So the attack reaches FOUND whenever r <= LIMIT and mu >= 1. For a random function, "
          "P[r > LIMIT] <= exp(-LIMIT (LIMIT - 1) / 2^257) < exp(-1.12) < 0.33, and P[mu = 0] <= LIMIT / 2^256 "
          "< 2^-127.", "prob")
    d.add("The success probability is therefore at least 0.67; the claim uses 0.6.", "prob_claim")
    d.add()
    d.add("## 6. Memory")
    d.add()
    d.add("At most 16 registers of 32 bytes (512 bytes) and at most 36 instructions of at most 40 bytes each "
          "(opcode, three register fields and a 256-bit immediate: 1,440 bytes), so 1,952 bytes < 2^11 in total. "
          "memory_log2_bytes = 11.", "memory")
    return d


def cite(doc: Doc, *marks: str) -> list[dict]:
    rows = []
    for mark in marks:
        line = doc.marks[mark]
        rows.append({"line": line, "text_sha256": hashlib.sha256(doc.lines[line - 1].encode()).hexdigest()})
    return rows


def lit(value: int) -> dict:
    return {"op": "literal", "value": str(value)}


def times(factor: int, plus: int = 0) -> dict:
    product = {"op": "multiply", "args": [lit(factor), lit(LIMIT)]}
    return {"op": "add", "args": [product, lit(plus)]} if plus else product


def old(name: str, value: int) -> dict:
    return {"table": "old_word_ram_primitive_caps", "name": name, "width": None, "value": value}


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
        ("immediate_loads", "LDI instructions (line 15 runs only on the MEET path)", lit(5 if case["fp"] else 4),
         old("load-immediate256", 0), ("ldi", "c_ldi", "l15")),
    ]
    # count_basis must be literally true on every halt path (13, 27, 28, 29):
    # counter-bounded rows are program-enforced maxima; HALT runs exactly once on every
    # path; the LDI total is a structural maximum because line 15 runs only on MEET.
    basis = {"halt": "exact", "immediate_loads": "worst_case"}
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


def claim(case: dict, doc: Doc, result: dict) -> dict:
    track = gate_track_for(case["family"], case["rounds"])
    value = track.draft_claim()
    value.pop("certificate_manifest")
    value.update(schema_version=4, submission_state="ready", gate_ledger="gate-ledger.json",
                 restrictions=[LABEL])
    value["claim"].update(time_log2=float(result["time_log2"]), time_unit=engine.TIME_UNIT,
                          memory_log2_bytes=11.0, preprocessing_log2=0, success_probability=0.6)
    value["heuristics"] = [{
        "id": "random-function", "role": "score-critical",
        "statement": "F behaves as a uniformly random function on 256-bit words for the rho analysis.",
        "scope": "Only the success probability of the Floyd search; the accounting is exact.",
        "extrapolation": "Standard random-function rho bound at LIMIT = 3 * 2^127.",
        "evidence_ids": [f"proof:{doc.marks['heuristic']}-{doc.marks['prob_claim']}"],
        "limitations": "Synthetic organizer test material; not a cryptanalytic contribution.",
    }]
    return value


def build_all() -> dict[str, dict[str, bytes]]:
    caps = json.loads(engine.CAPS_PATH.read_text())["floating_point_caps"]
    numerators = json.loads(engine.NUMERATORS_PATH.read_text())["gate_counts"]
    files = {}
    for case in CASES:
        target = f"{case['family']}-r{case['rounds']}"
        n_value, _ = engine.target_constants(target)
        if n_value != numerators.get(target, n_value):
            raise SystemExit("unexpected numerator")
        doc = proof(case, caps, n_value)
        text = "\n".join(doc.lines) + "\n"
        value = ledger(case, doc, caps)
        result = engine.evaluate(value, doc.lines)
        claim_value = claim(case, doc, result)
        engine.check_claim(result, claim_value, family=case["family"], rounds=case["rounds"])
        files[case["id"]] = {
            "proof.md": text.encode(),
            "gate-ledger.json": (json.dumps(value, indent=1) + "\n").encode(),
            "claim.json": (json.dumps(claim_value, indent=2, sort_keys=True) + "\n").encode(),
        }
    return files


README = f"""# {LABEL}

Organizer-authored synthetic candidates for the gate-ledger accounting dry run. They are
not historical submissions, are never scored and are never published to the board.

Each case is a Floyd rho collision search on the complete target hash of a fixed-length
message, written out in a declared 256-bit register ISA. Every instruction class maps to
a `hashsmash-operation-gate-caps-v7` entry. Both loops halt at LIMIT = 3 * 2^127
iterations, so every ledger count is a program-enforced maximum. The f64 and f32 cases
compute LIMIT in a fully exhibited floating-point preprocessing step priced at the v7 FP
caps. No case performs I/O or calls a library.

Regenerate or check with `python3 scripts/build_synthetic_gate_ledger_cases_v1.py [--check]`.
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
