#!/usr/bin/env python3
"""Write or check the pinned gate-ledger evaluator switch (inactive policy file).

`--check` verifies the committed file equals the regenerated one. Rewriting is a
reviewed builder action: it changes the gate-ledger track configuration hash.

The frozen-result binding names the offline-ledger basis and conservative engine v2
that every frozen entry's `policy` object carries; their files must hash to the
pinned values. The activated envelope is derived from `hashsmash-gate-tm-v2`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "pareto/reorg-policies/hashsmash-gate-ledger-v1-retained-v1.json"
V8 = ROOT / "pareto/reorg-policies/hashsmash-gate-cap-v8-retained-v1.json"
BASIS = ("hashsmash-offline-ledger-basis-v1", "pareto/frozen-results/offline-ledger-basis-v1.json",
         "b47cd54902fbec00940f9814af6bd31a980a60862d797f1bcdbacb517ddd82ef")
ENGINE_V2 = ("hashsmash-conservative-reorg-engine-v2", "scripts/conservative_reorg_engine_v2.py",
             "fc750fae13590ebc84b748dfef01ea1b04a6f1a9ed3a0837e52cda657a46414d")


def pin(path: str, **extra) -> dict:
    return {**extra, "path": path, "sha256": hashlib.sha256((ROOT / path).read_bytes()).hexdigest()}


def frozen_pin(identity: str, path: str, expected: str) -> dict:
    """The frozen entries bind these identities by hash; the bytes must not drift."""
    actual = hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
    if actual != expected:
        raise SystemExit(f"{path}: SHA-256 {actual} differs from the frozen binding {expected}")
    return {"id": identity, "sha256": expected}


def build() -> dict:
    sys.path.insert(0, str(ROOT))
    from pareto import gate_ledger

    v8 = json.loads(V8.read_text())
    return {
        "schema_version": "hashsmash-pareto-reorg-policy-v2",
        "policy_id": "hashsmash-gate-ledger-v1-retained-v1",
        "activation": "inactive",
        "supersedes": "hashsmash-gate-cap-v8-retained-v1",
        "families": ["sha256", "sha3-256", "blake3"],
        "routing": {
            "descriptor_bearing": "frozen-result lookup (scripts/frozen_pareto_results_v2.py); no candidate, provider or participant work",
            "descriptor_less": "live gate-ledger path: intake engine, unchanged paired validity review, accounting verification, engine score",
            "inactive": "manifest without the activated envelope: previous live path, unchanged",
        },
        "activation_manifest": "pareto/activation/benchmark.json",
        "frozen_result_scoring": {
            "operation_cap_policy": v8["live_scoring"]["operation_cap_policy"],
            "scoring_policy": frozen_pin(*BASIS),
            "prompt": frozen_pin(*ENGINE_V2),
        },
        "live_scoring": {
            "scoring_policy": pin("scoring-policies/hashsmash-gate-ledger-scoring-v2.json", id="hashsmash-gate-ledger-scoring-v2"),
            "ledger_schema": pin("schemas/hashsmash-gate-ledger-v2.schema.json", id="hashsmash-gate-ledger-v2"),
            "engine": pin("scripts/gate_ledger_engine.py"),
            "engine_primitives": pin("scripts/conservative_reorg_engine.py", commit="d23bcbe8ded5170083edeeedba22c220bf6c3307"),
            "operation_cap_policy": pin("scoring-policies/hashsmash-operation-gate-caps-v7.json", id="hashsmash-operation-gate-caps-v7"),
            "claim_schema": pin("pareto/schemas/claim-gate-ledger-v1.json", schema_version=4),
            "validity_rubrics": {"common": pin("judge/prompts/paired-common-v2.md", id="paired-common-v2"),
                                 "lane_cost": pin("judge/prompts/lane-cost-v2.md", id="lane-cost-v2")},
            "judge": {
                "stage": "lane_gate_ledger_verify_v3",
                "api": "responses", "reasoning_effort": "high", "max_output_tokens": 32768,
                "timeout_seconds": 1800, "max_attempts": 1,
                # Selected by the paired-lane variable; each provider gets only its own secret.
                "provider_variable": "HASHSMASH_JUDGE_PROVIDER",
                "providers": {
                    "bedrock": {"provider": "amazon-bedrock", "model": "us.openai.gpt-5.6-sol",
                                "region": "us-east-1", "credential_secret": "AWS_BEARER_TOKEN_BEDROCK"},
                    "openai": {"provider": "openai", "model": "gpt-5.6-sol",
                               "model_variable": "HASHSMASH_OPENAI_MODEL",
                               "endpoint": "https://api.openai.com/v1/responses",
                               "credential_secret": "OPENAI_API_KEY"},
                },
                "adapters": {name: pin(f"judge/{name}.py")
                             for name in ("bedrock_adapter", "openai_adapter", "provider_adapter")},
                "module": pin("judge/gate_ledger_review.py"),
                "prompt": pin("judge/prompts/gate-ledger-verify-v3.md", id="gate-ledger-verify-v3"),
                "review_schema": pin("schemas/review-gate-ledger-verify-v2.schema.json", id="review-gate-ledger-verify-v2"),
                "output_contract": pin("judge/prompts/bedrock-sol-json-v1.md"),
                "strategy": pin("judge/strategies/cost-skeptic-v1.md", id="cost-skeptic-v1"),
            },
        },
        "activated_scoring": gate_ledger.active_scoring_envelope(),
        "records": v8["records"],
    }


def render() -> str:
    return json.dumps(build(), indent=2, sort_keys=True) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        if OUTPUT.read_text() != render():
            print("gate-ledger switch pins are stale", file=sys.stderr)
            return 1
        return 0
    OUTPUT.write_text(render())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
