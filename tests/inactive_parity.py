#!/usr/bin/env python3
"""Run one ready organizer fixture per Pareto family through the inactive pipeline.

`python3 tests/inactive_parity.py <repo-root>` prints the score artifacts produced by
that checkout's pipeline with the offline fixture judge. The committed golden
(tests/fixtures/inactive-score-parity-845d9566.json) was produced from master
845d9566 this way; tests/test_gate_ledger_activation.py compares this branch with it.
"""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

FIXTURES = (("sha256", 39), ("sha3-256", 7), ("blake3", 3), ("poseidon", 8))
# Hashes of the evaluated configuration and the artifacts that embed it. Every
# track configuration hash changes with this branch's verifier and adapter files.
BINDING_KEYS = {"targetConfigSha256", "judgeConfigSha256", "dossierSha256", "certificateReportSha256"}


def run_all(repo: Path) -> dict:
    sys.path.insert(0, str(repo))
    from judge.bedrock_adapter import BedrockConfig
    from judge.tests.helpers import FixtureClient
    from pareto.scoring import evaluation_policies
    from pareto.targets import track_for
    from scripts import pareto_pipeline as pipeline
    from scripts.hashsmash_pipeline import RunPaths
    from tests.helpers import candidate_fixture

    phases = ["intake", "judge", "score"]
    if "command == 'accounting'" in Path(pipeline.__file__).read_text():
        phases.insert(2, "accounting")  # This branch's no-op stage when inactive.
    outputs = {}
    config = BedrockConfig(api_key="offline-fixture-no-credential", model="us.openai.gpt-5.6-sol")
    for family, rounds in FIXTURES:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            track = track_for(family, rounds)
            candidate = candidate_fixture(root, track, ready=True)
            paths = RunPaths.for_track(track, state_root=root / "pareto/.yukon", candidate=candidate)
            client = FixtureClient()
            evaluation = {"policies": evaluation_policies(family), "fields": {"scores": True, "validity": True}}
            with contextlib.redirect_stdout(io.StringIO()), \
                    patch.object(pipeline, "ROOT", root), \
                    patch.object(pipeline, "select_track", lambda *_args, **_kwargs: track), \
                    patch.object(pipeline.original.RunPaths, "for_track", return_value=paths), \
                    patch.object(pipeline.original, "_provider_from_env",
                                 return_value=("bedrock", config, lambda _: client)), \
                    patch.dict(os.environ, {"YUKON_EVALUATION": json.dumps(evaluation),
                                            "HASHSMASH_JUDGE_MODE": "single"}):
                for phase in phases:
                    code = pipeline.run(phase, family)
                    if code:
                        raise SystemExit(f"{family}: {phase} exited {code}")
            outputs[family] = json.loads((root / f"pareto/.yukon/scores/{family}.json").read_text())
    return outputs


def comparable(output: dict) -> dict:
    value = json.loads(json.dumps(output))
    for key in BINDING_KEYS:
        value.get("metrics", {}).pop(key, None)
    return value


if __name__ == "__main__":
    print(json.dumps(run_all(Path(sys.argv[1]).resolve()), indent=1, sort_keys=True))
