"""Organizer synthetic gate-ledger fixtures and the v7 cap table they price against.

Moved from the dry-run test modules (source commit 7700509f) without the paid dry-run staging.
"""

import json
import unittest

from scripts import build_synthetic_gate_ledger_cases_v1 as synthetic
from scripts import gate_ledger_engine as engine
from scripts import reference_operation_gate_caps_v7 as caps_v7


class SyntheticCaseTests(unittest.TestCase):
    def test_fixtures_are_current_and_pass_real_intake(self):
        files = synthetic.build_all()
        for case_id, contents in files.items():
            for name, data in contents.items():
                self.assertEqual((synthetic.OUTPUT / case_id / name).read_bytes(), data, (case_id, name))
        synthetic.validate(synthetic.OUTPUT)

    def test_coverage_families_rounds_and_fp(self):
        families = {case["family"] for case in synthetic.CASES}
        self.assertEqual(families, {"sha256", "sha3-256", "blake3"})
        self.assertEqual(len({(case["family"], case["rounds"]) for case in synthetic.CASES}), len(synthetic.CASES))
        fp_tables = set()
        for case in synthetic.CASES:
            ledger = json.loads((synthetic.OUTPUT / case["id"] / "gate-ledger.json").read_text())
            fp_tables |= {row["cap"]["name"] for row in ledger["categories"] if row["cap"]["table"] == "floating_point_caps"}
            self.assertEqual(ledger["direct_gate_components"], [])
            bases = {row["id"]: row["count_basis"] for row in ledger["categories"]}
            self.assertEqual(bases.pop("immediate_loads"), "worst_case")  # line 15 is conditional
            self.assertEqual(bases.pop("halt"), "exact")
            self.assertTrue(all(value in {"exact", "program_enforced_limit"} for value in bases.values()))
        self.assertEqual(fp_tables, {"f64.sqrt", "f64.mul", "i64.trunc_sat_f64_u",
                                     "f32.sqrt", "f32.mul", "i32.trunc_sat_f32_u"})

    def test_exhibited_preprocessing_computes_limit_with_the_counted_programs(self):
        from scripts import counted_float_lowering_v7 as fp
        for name, spec in synthetic.FP.items():
            width = spec["width"]
            root, _ = fp.run(f"{name}.sqrt", spec["constants"][0][1])
            product, _ = fp.run(f"{name}.mul", root, spec["constants"][1][1])
            truncated, _ = fp.run(spec["trunc"], product)
            self.assertEqual(truncated, spec["result"])
            self.assertEqual(truncated << spec["shift"], synthetic.LIMIT)
            self.assertLess(truncated, 1 << width)

    def test_every_instruction_and_count_is_in_the_ledger(self):
        for case in synthetic.CASES:
            proof = (synthetic.OUTPUT / case["id"] / "proof.md").read_text()
            ledger = json.loads((synthetic.OUTPUT / case["id"] / "gate-ledger.json").read_text())
            result = engine.evaluate(ledger, proof.splitlines())
            limit = synthetic.LIMIT
            counts = {row["id"]: int(row["count"]) for row in result["rows"] if "count" in row}
            self.assertEqual(counts["target_compressions"], 5 * limit)
            self.assertEqual(counts["branches"], 4 * limit + 1)
            self.assertEqual(counts["equality_tests"], 2 * limit + 1)
            self.assertNotIn("library", proof.lower().replace("no library", ""))
            for word in ("printf", "syscall", "hashlib", "import "):
                self.assertNotIn(word, proof)

    def test_every_count_basis_holds_on_every_halt_path(self):
        """Execute each exhibited program (parsed from its proof) with toy random functions."""
        import random
        import re
        rows = {"ADD": "counter_add", "EQ": "equality_tests", "LTU": "halt_limit_tests", "BNZ": "branches",
                "HALT": "halt", "MOV": "register_moves", "LDI": "immediate_loads", "F": "target_compressions",
                "FSQRT": "preprocessing_sqrt", "FMUL": "preprocessing_multiply", "FTRUNC": "preprocessing_truncate",
                "SHLI": "preprocessing_shift"}

        def substitute(expression, small):
            if expression.get("op") == "literal" and expression["value"] == str(synthetic.LIMIT):
                return {"op": "literal", "value": str(small)}
            return {key: ([substitute(item, small) for item in value] if key == "args" else value)
                    for key, value in expression.items()}

        for case in synthetic.CASES:
            proof = (synthetic.OUTPUT / case["id"] / "proof.md").read_text()
            ledger = json.loads((synthetic.OUTPUT / case["id"] / "gate-ledger.json").read_text())
            code = proof.split("```text\n", 1)[1].split("```", 1)[0].splitlines()
            program, labels = [], {}
            for line in code:
                body = line.split(";", 1)[0].split(None, 1)[1].strip()
                label = re.match(r"(\w+):\s*(.*)", body)
                if label:
                    labels[label.group(1)] = len(program)
                    body = label.group(2)
                op, _, args = body.partition(" ")
                program.append((op, [arg.strip() for arg in args.split(",")] if args else [], line.split()[0]))
            small = 5
            basis = {row["id"]: row["count_basis"] for row in ledger["categories"]}
            bounds = {row["id"]: engine.eval_expression(substitute(row["count"], small), "$", engine._Budget())
                      for row in ledger["categories"]}
            bounds["target_compressions"] = engine.eval_expression(
                substitute(ledger["target_compressions"]["count"], small), "$", engine._Budget())
            seen_halts, observed = set(), {}
            rng = random.Random(case["id"])
            for trial in range(3000):
                domain = rng.choice([4, 8, 16, 64])
                table = [rng.randrange(domain) for _ in range(domain)]
                regs, counts, pc = {}, {}, 0
                while True:
                    op, args, line_no = program[pc]
                    counts[rows[op]] = counts.get(rows[op], 0) + 1
                    pc += 1
                    if op == "LDI":
                        regs[args[0]] = small if args[0] == "LIMIT" else 0
                    elif op == "SHLI":
                        regs[args[0]] = small
                    elif op in {"FSQRT", "FMUL", "FTRUNC"}:
                        regs[args[0]] = 0
                    elif op == "MOV":
                        regs[args[0]] = regs[args[1]]
                    elif op == "F":
                        regs[args[0]] = table[regs[args[1]]]
                    elif op == "ADD":
                        regs[args[0]] = regs[args[1]] + 1
                    elif op == "EQ":
                        regs[args[0]] = int(regs[args[1]] == regs[args[2]])
                    elif op == "LTU":
                        regs[args[0]] = int(regs[args[1]] < regs[args[2]])
                    elif op == "BNZ":
                        if regs[args[0]]:
                            pc = labels[args[1]]
                    elif op == "HALT":
                        seen_halts.add(line_no)
                        break
                for row, bound in bounds.items():
                    value = counts.get(row, 0)
                    self.assertLessEqual(value, bound, (case["id"], row))
                    if basis.get(row) == "exact":
                        self.assertEqual(value, bound, (case["id"], row))
                    observed[row] = max(observed.get(row, 0), value)
            # Line 27 is a defensive halt: Floyd meets at i >= mu with i <= LIMIT, so L3 always
            # finishes within LIMIT iterations. Every reachable halt path is exercised.
            self.assertEqual(seen_halts, {"13", "28", "29"}, case["id"])
            # A worst_case row that is never attained would still be a bound, but here it is tight.
            self.assertEqual(observed["immediate_loads"], bounds["immediate_loads"])
            self.assertEqual(basis["immediate_loads"], "worst_case")


class CapTableTests(unittest.TestCase):
    def test_retained_v6_lists_carry_the_note_and_nothing_else_changed(self):
        table = json.loads(caps_v7.OUTPUT.read_text())
        v6 = json.loads(caps_v7.V6_OUTPUT.read_text())
        for section in (table["wasm"]["floating_point"], table["wasm"]["operation_coverage"]["floating"]):
            self.assertEqual(section[caps_v7.NOTE_KEY], caps_v7.SUPERSESSION)
        self.assertIn(caps_v7.NOTE_KEY, table["wasm"]["floating"])
        stripped = caps_v7.strip_notes(table["wasm"])
        self.assertEqual({k: v for k, v in stripped.items() if k != "floating"}, v6["wasm"])


if __name__ == "__main__":
    unittest.main()
