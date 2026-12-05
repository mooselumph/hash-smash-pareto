"""Offline tests for the accounting-verification judge contract; fake transport only."""

from copy import deepcopy
import json
import unittest

from judge import gate_ledger_review as review
from judge.provider_adapter import HttpResponse, JudgeInfraError
from scripts import gate_ledger_engine as engine
from tests import gate_ledger_fixtures as fx
from verifier.intake import _number_proof
from pathlib import Path

STORAGE = Path("/home/rraynor/.eigen-os/thread-storage/thr_tcwqb9gadu")
CASE04 = STORAGE / "glv22-execution-root/execution/case-04/raw-response.bin"
CASE04_EVIDENCE = STORAGE / "offline-reorg/gate-ledger-verify-dryrun-22-sol32768-r1/requests/case-04/prepared-evidence.json"
CASE08 = STORAGE / "offline-reorg/glv39r4-execution-root/execution/case-08/raw-response.bin"
CASE08_EVIDENCE = STORAGE / "offline-reorg/gate-ledger-verify-dryrun-39-sol32768-r4/requests/case-08/prepared-evidence.json"


def evidence(value=None):
    value = fx.ledger() if value is None else value
    result = engine.evaluate(value, fx.lines())
    return review.build_evidence(
        claim={"claim": {"time_log2": float(result["time_log2"])}},
        proof_numbered=_number_proof(fx.PROOF.encode())[0].decode(), ledger=value, engine_result=result,
        source_texts={"experiments/probe.py": "print('inert text')\n"},
        binding={"ledger_sha256": "0" * 64})


class Transport:
    def __init__(self, body, status=200):
        self.body, self.status, self.calls = body, status, 0

    def request(self, url, *, headers, body, timeout_seconds):
        self.calls += 1
        self.url, self.sent, self.timeout = url, body, timeout_seconds
        return HttpResponse(self.status, {}, self.body)


class ContractTests(unittest.TestCase):
    def test_accept_and_reject_reviews_validate(self):
        bundle = evidence()
        self.assertEqual(review.validate_review(fx.review_for(fx.ledger()), bundle)["verdict"], "accept")
        rejected = review.validate_review(fx.review_for(fx.ledger(), "reject"), bundle)
        reason = review.rejection_reason(rejected)
        self.assertIn("cap [trial_branches]", reason)
        self.assertIn("proof.md:L4", reason)

    def test_output_contract_violations_fail_closed(self):
        bundle = evidence()
        good = fx.review_for(fx.ledger())
        cases = {
            "modified ledger": lambda r: r.update(corrected_ledger=fx.ledger()),
            "replacement count": lambda r: r["category_checks"][0].update(corrected_count="1"),
            "score": lambda r: r.update(time_log2="1.0"),
            "reject without blocking": lambda r: r.update(verdict="reject"),
            "accept with failing check": lambda r: r["category_checks"][0].update(cap_covers_all_kinds=False),
            "accept with sample scaling": lambda r: r["category_checks"][0].update(sample_scaled=True),
            "accept with incomplete coverage": lambda r: r["coverage"].update(complete=False),
            "accept with omitted work": lambda r: r["coverage"].update(omitted_work=["setup"]),
            "accept with not covered": lambda r: r["coverage"].update(preprocessing="not_covered"),
            "accept with blocking": lambda r: r["findings"].append({
                "severity": "blocking", "kind": "count", "ledger_item": "trial_xor", "summary": "x",
                "evidence": ["proof.md:L3"]}),
            "missing category": lambda r: r["category_checks"].pop(),
            "reordered categories": lambda r: r["category_checks"].reverse(),
            "noncanonical count": lambda r: r["category_checks"][0].update(extracted_count="1e9"),
            "bad verdict": lambda r: r.update(verdict="accept_with_correction"),
        }
        for name, mutate in cases.items():
            candidate = deepcopy(good)
            mutate(candidate)
            with self.subTest(case=name), self.assertRaises(review.GateLedgerReviewError):
                review.validate_review(candidate, bundle)
        reject = fx.review_for(fx.ledger(), "reject")
        for ref in ("proof.md:L99", "source:experiments/other.py:L1", "ledger:unknown", "L3"):
            candidate = deepcopy(reject)
            candidate["findings"][0]["evidence"] = [ref]
            with self.subTest(ref=ref), self.assertRaises(review.GateLedgerReviewError):
                review.validate_review(candidate, bundle)

    def test_engine_field_evidence_is_checked_against_engine_result(self):
        """Case-04 root cause: real engine field names contain digits (time_log2)."""
        bundle = evidence()
        review_value = fx.review_for(fx.ledger(), "reject")
        review_value["findings"][0]["evidence"] = ["engine:time_log2", "engine:absolute_gate_work_bound"]
        self.assertEqual(review.validate_review(review_value, bundle)["verdict"], "reject")
        for ref in ("engine:no_such_field", "engine:Time", "policy:caps"):
            candidate = deepcopy(review_value)
            candidate["findings"][0]["evidence"] = [ref]
            with self.subTest(ref=ref), self.assertRaises(review.GateLedgerReviewError):
                review.validate_review(candidate, bundle)

    @unittest.skipUnless(CASE04.is_file() and CASE04_EVIDENCE.is_file(), "retained case-04 response unavailable")
    def test_retained_case04_response_now_validates_as_its_reject(self):
        parsed, _ = review.parse_sol_response(CASE04.read_bytes())
        evidence_v1 = json.loads(CASE04_EVIDENCE.read_text())
        self.assertEqual(review.validate_review(parsed, evidence_v1)["verdict"], "reject")
        self.assertIn("engine:time_log2", [ref for row in parsed["findings"] for ref in row["evidence"]])

    @unittest.skipUnless(CASE08.is_file() and CASE08_EVIDENCE.is_file(), "retained r4 case-08 response unavailable")
    def test_retained_case08_extra_category_row_still_fails_closed(self):
        parsed, _ = review.parse_sol_response(CASE08.read_bytes())
        bundle = json.loads(CASE08_EVIDENCE.read_text())
        ledger_ids = [row["id"] for row in bundle["submission"]["gate_ledger"]["categories"]]
        self.assertEqual([row["id"] for row in parsed["category_checks"]], ledger_ids + ["target_compressions"])
        with self.assertRaisesRegex(review.GateLedgerReviewError, "every ledger category once"):
            review.validate_review(parsed, bundle)
        trimmed = deepcopy(parsed)
        trimmed["category_checks"] = trimmed["category_checks"][:len(ledger_ids)]
        self.assertEqual(review.validate_review(trimmed, bundle)["verdict"], "reject")

    def test_prompt_states_the_category_checks_structure(self):
        prompt = review.system_prompt()
        self.assertIn("`category_checks` must contain exactly the ledger's `categories`", prompt)
        self.assertIn("never add a `category_checks` entry for target compressions", prompt)

    def test_schema_never_offers_a_ledger_or_score_field(self):
        schema = json.loads(review.SCHEMA_PATH.read_text())
        names = set()

        def walk(node):
            if isinstance(node, dict):
                names.update(node.get("properties", {}))
                for child in node.values():
                    walk(child)
            elif isinstance(node, list):
                for child in node:
                    walk(child)
        walk(schema)
        for forbidden in ("ledger", "categories", "count", "cap", "time_log2", "score", "absolute_gate_work_bound",
                          "corrected_ledger", "totals"):
            self.assertNotIn(forbidden, names)
        self.assertEqual(set(schema["properties"]["verdict"]["enum"]), {"accept", "reject"})


class ClientTests(unittest.TestCase):
    def config(self):
        return review.pinned_config("fixture-key")

    def test_pinned_judge_is_sol_on_bedrock_one_attempt_1800s(self):
        config = self.config()
        self.assertEqual((config.model, config.api, config.max_attempts, config.timeout_seconds, config.strategy),
                         ("us.openai.gpt-5.6-sol", "responses", 1, 1800.0, "cost-skeptic-v1"))

    def test_request_body_is_data_only_and_contains_the_contract(self):
        bundle = evidence()
        body = json.loads(review.request_body(self.config(), bundle))
        self.assertEqual(body["model"], review.MODEL)
        self.assertEqual(body["reasoning"], {"effort": "high"})
        self.assertFalse(body["store"])
        self.assertIn("ACCOUNTING VERIFICATION PROCEDURE", body["instructions"])
        self.assertIn("never output a ledger", body["instructions"])
        envelope = json.loads(body["input"][0]["content"])
        self.assertEqual(envelope["kind"], "UNTRUSTED_EVIDENCE")
        self.assertEqual(envelope["evidence"]["submission"]["gate_ledger"], fx.ledger())
        self.assertEqual(envelope["evidence"]["accounting_policy"]["cap_tables"]["neutral_caps"], {"K": 6375})

    def test_fake_sol_round_trip_and_single_attempt_failure(self):
        bundle = evidence()
        transport = Transport(fx.sol_payload(fx.review_for(fx.ledger(), "reject")))
        client = review.GateLedgerBedrockClient(self.config(), transport=transport)
        dossier = review.run_review(bundle, client)
        self.assertEqual(dossier["verdict"], "reject")
        self.assertEqual(transport.calls, 1)
        self.assertEqual(transport.timeout, 1800.0)
        self.assertEqual(dossier["provenance"]["returned_model"], "us.openai.gpt-5.6-sol")
        for body in (b"not json", fx.sol_payload({"verdict": "accept"}),
                     fx.sol_payload(fx.review_for(fx.ledger())).replace(b'"completed"', b'"incomplete"', 1)):
            transport = Transport(body)
            client = review.GateLedgerBedrockClient(self.config(), transport=transport)
            with self.subTest(body=body[:20]), self.assertRaises(JudgeInfraError):
                review.run_review(bundle, client)
            self.assertEqual(transport.calls, 1)

    def test_wrong_stage_is_refused(self):
        client = review.GateLedgerBedrockClient(self.config(), transport=Transport(b""))
        with self.assertRaises(ValueError):
            client._request_body("lane_cost", evidence())


if __name__ == "__main__":
    unittest.main()
