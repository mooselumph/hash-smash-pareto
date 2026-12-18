#!/usr/bin/env python3
"""Pareto transport around the original HashSmash judge; no participant host execution."""
from pathlib import Path
import argparse
import os
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from pareto.targets import FAMILIES, track_for, validate_admission
from pareto.scoring import evaluation_policies, normalized_score, objectives, scoring_metadata
from pareto import gate_ledger as switch
from judge.lanes import rubric_overrides
from scripts import hashsmash_pipeline as original
from scripts import pareto_gate_ledger as gate_ledger
from scripts.frozen_pareto_results_v2 import DEFAULT_API_BASE, RESULTS_ROOT, TOKEN_ENV, execute_lookup
from verifier.constants import MAX_CLAIM_BYTES
from verifier.errors import VerificationError
from verifier.intake import _scan_candidate, _read_regular_file, validate_candidate
from verifier.io import atomic_write_json, load_json_bytes
from experiments import DEFAULT_DOCKER_IMAGE, ExperimentError, ExperimentSetupError


def select_track(family, gate_ledger=False, *, addressed_memory=False):
    candidate = ROOT / 'pareto/candidates' / family
    files = _scan_candidate(candidate)
    if 'claim.json' not in files:
        raise VerificationError('claim.json is required')
    claim = load_json_bytes(_read_regular_file(candidate / 'claim.json', files['claim.json'], MAX_CLAIM_BYTES, 'claim.json'), 'claim.json')
    if not isinstance(claim, dict):
        raise VerificationError('claim must be an object')
    rounds = claim.get('rounds')
    base = track_for(family, rounds)
    if gate_ledger and (not addressed_memory or claim != base.draft_claim()):
        return switch.track_for(family, rounds, addressed_memory=addressed_memory)
    # The source keeps the pristine legacy organizer draft. It can only emit a
    # null result, and the candidate helper upgrades it when preparing a new draft.
    return base


def context(family):
    raw = os.environ.get('YUKON_EVALUATION')
    if raw is None:
        return None
    value = load_json_bytes(raw.encode('utf-8'), 'trusted YUKON_EVALUATION')
    if not isinstance(value, dict) or not isinstance(value.get('fields'), dict):
        raise ValueError('invalid trusted YUKON_EVALUATION')
    supported = [evaluation_policies(family)]
    if family in switch.FAMILIES:
        # The activated manifest: frozen reorg lookup plus live gate-ledger scoring.
        supported.extend((switch.active_evaluation_policies(family), switch.addressed_evaluation_policies(family)))
    if switch.uses_addressed_memory(family, value) and 'retained_result' in value:
        raise ValueError('addressed-memory scoring requires a live verifier evaluation')
    if value.get('policies') not in supported:
        raise ValueError('this pinned HashSmash judge does not support the requested policy versions')
    # Yukon transports objectives inside our scoring-policy envelope.
    # If a caller also supplies them at top level, disagreement is an error.
    if 'objectives' in value and value['objectives'] != objectives():
        raise ValueError('this pinned HashSmash judge does not support the requested objectives')
    fields = value['fields']
    if set(fields) != {'scores', 'validity'} or any(type(v) is not bool for v in fields.values()) or not any(fields.values()):
        raise ValueError('invalid requested Pareto fields')
    return value


def invalid(reason):
    return {'valid': False, 'scores': None, 'reason': str(reason)[:4000] or 'Candidate did not qualify'}


def run(command, family):
    root = ROOT / 'pareto/.yukon'
    work = root / 'work/tracks' / f'{family}-pareto'
    gate = work / 'pareto-outcome.json'
    output = root / 'scores' / f'{family}.json'
    evaluation = context(family)  # Malformed platform settings are infrastructure errors, not judgments.
    addressed_memory = switch.uses_addressed_memory(family, evaluation)
    gated = addressed_memory or switch.is_active(family, evaluation)
    if gated and 'retained_result' in evaluation:
        raise ValueError('descriptor-bearing evaluation must use the frozen lookup all-mode')
    scoring_only = bool(gated and evaluation['fields'] == {'scores': True, 'validity': False})
    price_ledger = gated and (not addressed_memory or evaluation['fields']['scores'])
    admission = evaluation.get('admission') if evaluation else None
    if admission is not None:
        accepted = validate_admission(family, admission)
    else:
        accepted = None  # Baselines and reorgs deliberately bypass current admission.
    if command == 'intake':
        gate.unlink(missing_ok=True)
        output.unlink(missing_ok=True)
        try:
            track = select_track(family, gated, addressed_memory=addressed_memory)
            if accepted is not None and track.rounds not in accepted:
                atomic_write_json(gate, invalid(f'Round count {track.rounds} was not accepted when this submission was queued'))
                return 0
            paths = original.RunPaths.for_track(track)
            package = validate_candidate(paths.candidate, track=track)
            if package['submission_state'] == 'ready':
                manifest = package.get('experiment_manifest')
                if manifest and any(x['kind'] == 'python-message-pairs-v1' for x in manifest['experiments']):
                    subprocess.run(['docker', 'pull', '--platform', 'linux/amd64', DEFAULT_DOCKER_IMAGE], check=True)
            status = original.run_intake(paths)
            if not status and price_ledger:
                try:
                    gate_ledger.intake_check(paths)
                except VerificationError as error:
                    atomic_write_json(gate, invalid(f'Gate ledger rejected at intake: {error}'))
                    return 0
            atomic_write_json(gate, invalid('Draft organizer template; not a submission') if status else {'intake': 'passed'})
        except ExperimentSetupError:
            raise
        except (VerificationError, ExperimentError) as error:
            atomic_write_json(gate, invalid(error))
        except RecursionError:
            # Untrusted claim.json nesting beyond the parser limit is a rejection, not a crash.
            atomic_write_json(gate, invalid('Candidate JSON nesting exceeds the parser limit'))
        return 0
    outcome = load_json_bytes(gate.read_bytes(), str(gate))
    if command == 'judge':
        if outcome.get('valid') is False:
            return 0
        paths = original.RunPaths.for_track(select_track(family, gated, addressed_memory=addressed_memory))
        if scoring_only:
            return 0  # Validity is unchanged; only the accounting stage runs.
        if gated:
            rubrics = switch.ADDRESSED_VALIDITY_RUBRICS if addressed_memory else switch.VALIDITY_RUBRICS
            with rubric_overrides(rubrics):
                status = original.run_judge(paths)
        else:
            status = original.run_judge(paths)
        if status == 3:
            return 3
        if status:
            # The original judge has already produced and bound the negative dossier.
            aggregate = load_json_bytes(paths.aggregate.read_bytes(), str(paths.aggregate))
            atomic_write_json(gate, invalid(f"Original HashSmash judge: {aggregate['status']}"))
        return 0
    if command == 'accounting':
        if not price_ledger or outcome.get('valid') is False:
            return 0
        paths = original.RunPaths.for_track(select_track(family, gated, addressed_memory=addressed_memory))
        dossier = gate_ledger.run_accounting(paths)
        if dossier is None:
            return 3
        if dossier['verdict'] == 'reject':
            # Unsupported accounting is a rejection with the judge's findings; never a rewrite.
            atomic_write_json(gate, invalid(gate_ledger.review.rejection_reason(dossier['review'])))
        return 0
    if command == 'score' and gated:
        return gated_score(family, evaluation, outcome, output, scoring_only, addressed_memory=addressed_memory)
    if command == 'score':
        if outcome.get('valid') is False:
            result = outcome
        else:
            paths = original.RunPaths.for_track(select_track(family))
            original.run_score(paths)  # Revalidates the exact original dossier and cost review.
            scalar = load_json_bytes(paths.score.read_bytes(), str(paths.score))
            # Project independently verified raw bounds; never relabel an old tuple.
            projected = normalized_score(family, scalar['metrics'])
            scores = [paths.track.rounds, projected] if evaluation is None or evaluation['fields']['scores'] else None
            result = {'valid': True, 'scores': scores, 'metrics': scalar['metrics']}
        result.setdefault('metrics', {}).update(paretoAdapter='hashsmash-pareto-v1', familyId=family,
            supportedRoundCounts=list(range(FAMILIES[family][1], FAMILIES[family][2]+1)),
            **scoring_metadata(family),
            costModelId='orchard-field-ram-v2' if family == 'poseidon' else 'collision-frontier-v5',
            timeUnit='target-compressions')
        atomic_write_json(output, result)
        return 0
    raise ValueError('unknown pipeline phase')


def gated_score(family, evaluation, outcome, output, scoring_only, *, addressed_memory=False):
    """Engine score on an accepted ledger under the selected verifier."""
    if outcome.get('valid') is False:
        result = {'scores': None, 'reason': outcome['reason']} if scoring_only else outcome
    else:
        paths = original.RunPaths.for_track(select_track(family, True, addressed_memory=addressed_memory))
        metrics = {}
        if not scoring_only:
            original.run_score(paths)  # Binds the unchanged validity aggregate.
            validity = load_json_bytes(paths.score.read_bytes(), str(paths.score))
            metrics = validity['metrics']
        if not addressed_memory or evaluation['fields']['scores']:
            metrics.update(gate_ledger.score_metrics(paths))
            if not scoring_only and metrics['timeLog2'] != float(validity['score']):
                raise VerificationError('validity score and gate-ledger engine disagree')
        else:
            for field in ('timeLog2', 'memoryLog2Bytes', 'preprocessingLog2', 'nonuniformAdviceLog2Bytes'):
                metrics.pop(field, None)
        scores = ([paths.track.rounds, switch.normalized_score(metrics, addressed_memory=addressed_memory)]
                  if evaluation['fields']['scores'] else None)
        result = {'scores': scores, 'metrics': metrics}
        if not scoring_only:
            result['valid'] = True
    result.setdefault('metrics', {}).update(paretoAdapter='hashsmash-pareto-v1', familyId=family,
        supportedRoundCounts=list(range(FAMILIES[family][1], FAMILIES[family][2]+1)),
        **switch.gate_scoring_metadata(addressed_memory=addressed_memory))
    if not scoring_only or addressed_memory:
        model_id = switch.ADDRESSED_MODEL_ID if addressed_memory else switch.GATE_MODEL_ID
        result['metrics'].update(costModelId=model_id, timeUnit=gate_ledger.engine.TIME_UNIT)
    atomic_write_json(output, result)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['intake', 'judge', 'accounting', 'score', 'all'])
    parser.add_argument('--family', choices=FAMILIES, required=True)
    args = parser.parse_args()
    try:
        evaluation = context(args.family)
        if switch.is_active(args.family, evaluation) and 'retained_result' in evaluation:
            if args.command != 'all':
                raise ValueError('descriptor-bearing evaluation requires all-mode')
            token = os.environ.get(TOKEN_ENV)
            if not token:
                raise ValueError(f'{TOKEN_ENV} is required')
            execute_lookup(
                args.family,
                RESULTS_ROOT / f'{args.family}.json',
                ROOT / 'pareto/.yukon/reorg-judgment-record',
                token=token,
                api_base=os.environ.get('HASHSMASH_RECORDS_API_BASE_URL', DEFAULT_API_BASE),
            )
            return 0
        for phase in ('intake', 'judge', 'accounting', 'score') if args.command == 'all' else (args.command,):
            code = run(phase, args.family)
            if code:
                return code
        return 0
    except (OSError, ValueError, ExperimentSetupError, subprocess.SubprocessError) as error:
        print(f'Pareto pipeline infrastructure failure: {error}', file=sys.stderr)
        return 3


if __name__ == '__main__':
    raise SystemExit(main())
