"""Direct-OpenAI accounting stage: provider routing, request bytes, parsing and workflow secrets."""

import hashlib
import json
from pathlib import Path
import unittest

from judge import gate_ledger_review as review
from judge.provider_adapter import JudgeInfraError
from pareto import gate_ledger as switch
from tests import gate_ledger_fixtures as fx
from tests.test_gate_ledger_review import Transport, evidence

ROOT = Path(__file__).resolve().parents[1]
PROMPT_SHA256 = "b180302350cdc44fff641f29e664b44edf211d0fabd4f289a859e54f3ccb76ac"


def openai_payload(review_value, *, model="gpt-5.6-sol", status="completed", content=None):
    block = content or {"type": "output_text", "text": json.dumps(review_value)}
    return json.dumps({
        "id": "resp_openai_fixture", "object": "response", "status": status, "model": model,
        "error": None, "incomplete_details": None if status == "completed" else {"reason": "max_output_tokens"},
        "output": [{"type": "reasoning", "id": "rs_1", "summary": []},
                   {"type": "message", "role": "assistant", "status": "completed", "content": [block]}],
        "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
    }).encode()


class ProviderSelectionTests(unittest.TestCase):
    def test_bedrock_and_openai_are_selected_by_the_paired_lane_variables(self):
        bedrock = review.client_from_env({"HASHSMASH_JUDGE_PROVIDER": "bedrock",
                                          "AWS_BEARER_TOKEN_BEDROCK": "fixture-token"}, transport=Transport(b""))
        self.assertIsInstance(bedrock, review.GateLedgerBedrockClient)
        self.assertEqual((bedrock.config.model, bedrock.config.region), (review.MODEL, review.REGION))
        openai = review.client_from_env({"HASHSMASH_JUDGE_PROVIDER": " OpenAI ", "OPENAI_API_KEY": "sk-fixture",
                                         "HASHSMASH_OPENAI_MODEL": "gpt-5.6-sol"}, transport=Transport(b""))
        self.assertIsInstance(openai, review.GateLedgerOpenAIClient)
        config = openai.config
        self.assertEqual((config.model, config.max_attempts, config.timeout_seconds, config.reasoning_effort,
                          config.strategy, config.max_tokens),
                         ("gpt-5.6-sol", 1, 1800.0, "high", "cost-skeptic-v1", 32768))
        self.assertNotIn("sk-fixture", repr(config))

    def test_unknown_or_missing_input_fails_closed(self):
        for environ in (
            {}, {"HASHSMASH_JUDGE_PROVIDER": "openrouter", "OPENAI_API_KEY": "sk"},
            {"HASHSMASH_JUDGE_PROVIDER": "anthropic"},
            {"HASHSMASH_JUDGE_PROVIDER": "openai", "HASHSMASH_OPENAI_MODEL": "gpt-5.6-sol"},
            {"HASHSMASH_JUDGE_PROVIDER": "openai", "OPENAI_API_KEY": "sk"},
            {"HASHSMASH_JUDGE_PROVIDER": "openai", "OPENAI_API_KEY": "sk", "HASHSMASH_OPENAI_MODEL": "gpt-5.6-mini"},
            {"HASHSMASH_JUDGE_PROVIDER": "bedrock", "OPENAI_API_KEY": "sk"},
        ):
            with self.subTest(environ=sorted(environ)), self.assertRaises(ValueError):
                review.client_from_env(environ, transport=Transport(b""))

    def test_stage_config_cannot_be_relaxed(self):
        for change in ({"max_attempts": 2}, {"timeout_seconds": 300.0}):
            with self.subTest(change), self.assertRaises(ValueError):
                review.GateLedgerOpenAIConfig(api_key="sk", model="gpt-5.6-sol", **change)
        with self.assertRaises(ValueError):
            review.GateLedgerOpenAIConfig(api_key="has space", model="gpt-5.6-sol")


class RequestBodyTests(unittest.TestCase):
    def test_openai_body_is_the_bedrock_body_with_only_the_model_changed(self):
        bundle = evidence()
        bedrock = review.request_body(review.pinned_config("fixture"), bundle)
        openai = review.openai_request_body(review.pinned_openai_config("sk-fixture"), bundle)
        self.assertEqual(openai, bedrock.replace(b'"model":"us.openai.gpt-5.6-sol"', b'"model":"gpt-5.6-sol"', 1))
        left, right = json.loads(bedrock), json.loads(openai)
        self.assertEqual({key for key in left if left[key] != right[key]}, {"model"})
        self.assertEqual(hashlib.sha256(review.PROMPT_PATH.read_bytes()).hexdigest(), PROMPT_SHA256)
        self.assertIn(review.PROMPT_PATH.read_text().strip(), right["instructions"])
        self.assertEqual(right["input"][0]["content"].encode(), review.user_message(bundle).encode())
        self.assertEqual((right["store"], right["reasoning"], right["max_output_tokens"]),
                         (False, {"effort": "high"}, 32768))
        client = review.GateLedgerOpenAIClient(review.pinned_openai_config("sk-fixture"), transport=Transport(b""))
        self.assertEqual(client._request_body(review.STAGE, bundle), openai)
        with self.assertRaises(ValueError):
            client._request_body("lane_cost", bundle)


class ResponseParsingTests(unittest.TestCase):
    def client(self, body, status=200):
        transport = Transport(body, status)
        return review.GateLedgerOpenAIClient(review.pinned_openai_config("sk-fixture"), transport=transport), transport

    def test_valid_payload_round_trips_with_cross_check_and_one_call(self):
        bundle = evidence()
        client, transport = self.client(openai_payload(fx.review_for(fx.ledger())))
        dossier = review.run_review(bundle, client)
        self.assertEqual(dossier["verdict"], "accept")
        self.assertEqual((transport.calls, transport.timeout, transport.url),
                         (1, 1800.0, "https://api.openai.com/v1/responses"))
        self.assertEqual(dossier["provenance"]["provider"], "openai")
        self.assertEqual(dossier["provenance"]["returned_model"], "gpt-5.6-sol")
        understated = fx.review_for(fx.ledger())
        understated["category_checks"][0]["extracted_count"] += "0"
        client, _ = self.client(openai_payload(understated))
        dossier = review.run_review(bundle, client)
        self.assertEqual((dossier["judge_verdict"], dossier["verdict"]), ("accept", "reject"))

    def test_refusal_incomplete_wrong_model_and_contract_violations_fail_closed(self):
        bundle = evidence()
        good = fx.review_for(fx.ledger())
        cases = {
            "refusal": openai_payload(good, content={"type": "refusal", "refusal": "I can't help."}),
            "incomplete": openai_payload(good, status="incomplete"),
            "wrong model": openai_payload(good, model="gpt-5.6-mini"),
            "bedrock model id": openai_payload(good, model="us.openai.gpt-5.6-sol"),
            "contract": openai_payload({"verdict": "accept"}),
            "not json": b"not json",
        }
        for name, body in cases.items():
            client, transport = self.client(body)
            with self.subTest(name), self.assertRaises(JudgeInfraError):
                review.run_review(bundle, client)
            self.assertEqual(transport.calls, 1)
        for status in (429, 500):
            client, transport = self.client(b'{"error":{"message":"busy"}}', status)
            with self.subTest(status=status), self.assertRaises(JudgeInfraError):
                review.run_review(bundle, client)
            self.assertEqual(transport.calls, 1)  # No retry.


class SwitchAndWorkflowTests(unittest.TestCase):
    def test_switch_pins_both_providers_and_the_adapters(self):
        judge = switch.switch_policy()["live_scoring"]["judge"]
        self.assertEqual(judge["provider_variable"], "HASHSMASH_JUDGE_PROVIDER")
        self.assertEqual(judge["providers"]["openai"]["model"], review.OPENAI_MODEL)
        self.assertEqual(judge["providers"]["openai"]["credential_secret"], "OPENAI_API_KEY")
        self.assertEqual(judge["providers"]["bedrock"]["credential_secret"], "AWS_BEARER_TOKEN_BEDROCK")
        pinned = {row["path"] for row in switch.pinned_files()}
        self.assertTrue({"judge/openai_adapter.py", "judge/bedrock_adapter.py", "judge/provider_adapter.py",
                         "judge/gate_ledger_review.py"} <= pinned)
        switch.verify_pins()

    def test_activated_accounting_job_maps_only_the_selected_provider_secret(self):
        workflow = (ROOT / ".github/workflows/pareto-review.yml").read_text()
        job = workflow.split("  accounting:\n", 1)[1].split("\n  score:\n", 1)[0]
        self.assertIn("if: needs.classify.outputs.gate_ledger == 'true'", job)
        header, steps = job.split("    steps:\n", 1)
        self.assertNotIn("secrets.", header)
        blocks = ["      - name:" + block for block in steps.split("      - name:")[1:]]
        secrets = {block.splitlines()[0]: sorted(set(
            line.split("secrets.", 1)[1].split()[0] for line in block.splitlines() if "secrets." in line))
            for block in blocks}
        bedrock = next(block for block in blocks if "with Bedrock" in block)
        openai = next(block for block in blocks if "with OpenAI" in block)
        self.assertIn("if: ${{ vars.HASHSMASH_JUDGE_PROVIDER == 'bedrock' }}", bedrock)
        self.assertIn("if: ${{ vars.HASHSMASH_JUDGE_PROVIDER == 'openai' }}", openai)
        self.assertEqual({name: value for name, value in secrets.items() if value}, {
            bedrock.splitlines()[0]: ["AWS_BEARER_TOKEN_BEDROCK"],
            openai.splitlines()[0]: ["OPENAI_API_KEY"],
        })
        validate = next(block for block in blocks if "Validate accounting provider" in block)
        self.assertIn("bedrock|openai) ;;", validate)
        self.assertIn("exit 2", validate)


if __name__ == "__main__":
    unittest.main()
