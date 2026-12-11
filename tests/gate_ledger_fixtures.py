"""Organizer-owned gate-ledger fixtures; synthetic text, not a cryptanalytic proof."""

from copy import deepcopy
import hashlib
import json

from scripts import gate_ledger_engine as engine
from verifier.io import atomic_write_json

PROOF = """# Mock-only gate-ledger fixture
Not a cryptanalytic proof.
The search loop aborts after exactly 1099511627776 trials (hard stop).
Each trial executes 1000 XOR256 operations and 200 conditional branches.
Setup draws 1 independent uniform random word and runs 5000 other word operations.
No target compressions are evaluated.
"""


def lines():
    return PROOF.splitlines()


def cite(*numbers):
    text = lines()
    return [{"line": n, "text_sha256": hashlib.sha256(text[n - 1].encode()).hexdigest()} for n in numbers]


def literal(value):
    return {"op": "literal", "value": str(value)}


def product(*values):
    return {"op": "multiply", "args": [literal(value) for value in values]}


def old_cap(name, value):
    return {"table": "old_word_ram_primitive_caps", "name": name, "width": None, "value": value}


def ledger(target="blake3-r3", memory="20"):
    value = {
        "schema_version": "hashsmash-gate-ledger-v2",
        "target_id": target,
        "memory_log2_bytes": memory,
        "categories": [
            {"id": "trial_xor", "description": "XOR256 per trial times the hard stop",
             "count": product(1099511627776, 1000), "count_basis": "program_enforced_limit",
             "cap": old_cap("xor256", 256), "citations": cite(3, 4)},
            {"id": "trial_branches", "description": "conditional branches per trial times the hard stop",
             "count": product(1099511627776, 200), "count_basis": "program_enforced_limit",
             "cap": old_cap("conditional-branch256", 1532), "citations": cite(3, 4)},
            {"id": "setup_random", "description": "one random word",
             "count": literal(1), "count_basis": "exact",
             "cap": old_cap("independent-uniform-random256", 0), "citations": cite(5)},
            {"id": "setup_other", "description": "other setup word operations at neutral K",
             "count": literal(5000), "count_basis": "exact",
             "cap": {"table": "neutral_caps", "name": "K", "width": None, "value": 6375}, "citations": cite(5)},
        ],
        "target_compressions": {"count": literal(0), "citations": []},
        "direct_gate_components": [],
        "totals": {"absolute_gate_work_bound": "1", "time_log2": "0.000000000000"},
    }
    return finalize(value)


def finalize(value):
    """Recompute declared totals so a fixture or mutant is arithmetically self-consistent."""
    return engine.with_totals(value, lines())


def gate_claim(track, value, *, ready=True):
    result = engine.evaluate(value, lines(), addressed_memory=track.addressed_memory)
    claim = track.draft_claim()
    claim.update(schema_version=4, submission_state="ready" if ready else "draft", gate_ledger="gate-ledger.json")
    claim["claim"].update(time_log2=float(result["time_log2"]), memory_log2_bytes=float(value["memory_log2_bytes"]),
                          time_unit=engine.TIME_UNIT)
    return claim


def gate_candidate(root, track, value=None, *, claim=None):
    value = ledger(track.target_id) if value is None else value
    candidate = root / "inputs" / track.id
    candidate.mkdir(parents=True)
    atomic_write_json(candidate / "claim.json", claim or gate_claim(track, value))
    (candidate / "proof.md").write_text(PROOF)
    (candidate / "gate-ledger.json").write_text(json.dumps(value, indent=1) + "\n")
    atomic_write_json(candidate / "certificates" / "manifest.json", {"schema_version": 2, "certificates": []})
    return candidate


def review_for(value, verdict="accept"):
    """A contract-valid accounting review for the fixture ledger."""
    checks = [{
        "id": row["id"], "extracted_count": str(engine.eval_expression(row["count"], "$", engine._Budget())),
        "count_supported": True, "operation_kinds": ["fixture"], "cap_covers_all_kinds": True,
        "count_direction_valid": True, "sample_scaled": False, "assessment": "Matches proof.md:L3-L5.",
    } for row in value["categories"]]
    findings = []
    if verdict == "reject":
        checks[1]["cap_covers_all_kinds"] = False
        findings.append({"severity": "blocking", "kind": "cap", "ledger_item": checks[1]["id"],
                         "summary": "Branches priced below their table cap.", "evidence": ["proof.md:L4", f"ledger:{checks[1]['id']}"]})
    return {
        "verdict": verdict, "category_checks": checks,
        "target_compression_check": {"extracted_count": "0", "count_supported": True, "assessment": "None (L6)."},
        "direct_component_checks": [{"id": row["id"], "gate_count_supported": True, "assessment": "Exhibited."}
                                    for row in value["direct_gate_components"]],
        "coverage": {"complete": True, "preprocessing": "covered", "failed_trials": "covered",
                     "recovery": "not_applicable", "amplification": "not_applicable", "omitted_work": []},
        "findings": findings, "rationale": "Fixture review.",
    }


def sol_payload(review):
    return json.dumps({
        "id": "resp_fixture", "status": "completed", "model": "us.openai.gpt-5.6-sol",
        "error": None, "incomplete_details": None,
        "output": [{"type": "message", "role": "assistant", "status": "completed",
                    "content": [{"type": "output_text", "text": json.dumps(review)}]}],
        "usage": {"input_tokens": 10, "output_tokens": 5},
    }).encode()
