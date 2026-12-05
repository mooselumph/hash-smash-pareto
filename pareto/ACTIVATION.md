# Gate-ledger and frozen-reorg activation

This runbook activates evaluator policy `hashsmash-gate-ledger-v1-retained-v1` for
SHA-256, SHA3-256 and BLAKE3. It does not authorize a Yukon request, release, secret
change or admission change; each needs its owner's separate approval. Poseidon is
never affected.

## What activation is

Activation is one reviewed commit that replaces `pareto/benchmark.json` with the
committed [activated manifest](./activation/benchmark.json). For each of the three
families it changes exactly three values:

| Key | Inactive (merged default) | Activated |
| --- | --- | --- |
| `paretoPolicies.scoring` | `hashsmash-scalar-tm-v1`, `collision-frontier-v5`, `target-compressions` | `hashsmash-gate-tm-v2`, `collision-gates-v2`, `canonical-complete-hash-equivalents`, `memoryFormulaId`, plus `reorg_policy: hashsmash-gate-ledger-v1-retained-v1` and `retained_result: yukon-retained-result-v1` |
| `runner.artifactArchive` | absent | `{"names": ["reorg-judgment-record"]}` |
| `runner.maxConcurrentWorkflows` | absent | `8` |

The workflow cap enables Yukon #1732's within-track parallel replay dispatch (Yukon commit
`671d5663`, which must be deployed in production before the reorg), and it stays in force
afterwards as a limit of 8 concurrent live validations per track.

Nothing else changes: not code, the switch file, workflows, the Poseidon track,
admission or candidate templates. The adapter selects every activated behavior from
that exact envelope, so a single manifest change at once:

- runs the workflow's accounting job, which is skipped (with no provider secret)
  for every other envelope;
- selects two gate-aware texts for the unchanged paired validity review:
  [`paired-common-v2`](../judge/prompts/paired-common-v2.md), the common rules for every
  lane, and [`lane-cost-v2`](../judge/prompts/lane-cost-v2.md), the cost-lane rubric. They
  name `collision-gates-v2` and `hashsmash-gate-tm-v2`, leave exact gate pricing to the
  engine and accounting stage, and keep the older cost models only as history. These
  are the only paired prompt texts that differ, and the switch pins both. The inactive
  form keeps the `-v1` texts byte for byte;

- moves base scoring to `hashsmash-gate-tm-v2` in `collision-gates-v2` units;
- requires a [gate ledger](./GATE_LEDGER.md) (claim schema 4) for every descriptor-less
  job, including new submissions;
- routes descriptor-bearing reorg replays to the frozen results in
  [frozen-results/](./frozen-results/), bound to the offline-ledger basis
  (`b47cd549…`) and conservative engine v2 (`fc750fae…`).

New submissions and the reorg therefore share one evaluator revision. The scoring
policy change needs a Yukon reorg, which is the frozen-result reorg itself. A second
reorg is not needed.

`tests/test_gate_ledger_activation.py` checks the activated form against Yukon's
schema-v2 manifest rules and checks the switch and frozen-result hashes. It scores the
five synthetic fixtures through intake, the engine and `hashsmash-gate-tm-v2`. It
asserts that the two forms differ only in the keys above, and that the paired prompts
they select differ only by the `paired-common` and `lane_cost` substitutions.
`tests/test_gate_ledger_hardening.py` checks that no activated paired prompt presents
`collision-frontier`, target compressions or `word_operation` as current. It also runs
one clean synthetic fixture through intake, the full fixture validity panel,
accounting and score.
`tests/test_gate_ledger_hardening.py` asserts that the inactive form's score outputs
equal master `845d9566` for one ready fixture per family, apart from configuration
hashes (golden: `tests/fixtures/inactive-score-parity-845d9566.json`).

## Yukon-unsafe labels

Both PRs need `yukon-unsafe`.

- **Merge PR (this code, inactive).** Ordinary scoring is unchanged: same policy, cost
  model, units and pipeline decisions. But every track's configuration hash changes.
  `verifier/intake.py` and `verifier/schema_validation.py` gain the inert gate-ledger
  claim branch, and `verifier/*.py` is hashed into every track configuration.
  `judge/lanes.py` gains the rubric-override hook, unused unless activated; it is part of
  every track's qualification-policy hash.
  `scripts/pareto_pipeline.py`, `pareto/scoring.py` and the new `pareto/gate_ledger.py`
  are hashed into every Pareto track configuration, Poseidon included. Scores pending
  promotion carry the old `targetConfigSha256`, so the builder guide requires the label.
  The change cannot be made label-free: the retained offline consolidator (whose hash is
  recorded in the basis) and the frozen lookup import `pareto.scoring`, and the gate
  track needs the verifier branch.
- **Activation PR.** It changes the scoring policy, units and admission rule for three
  tracks, so pending scores are invalid.

## Preconditions

1. The merge PR has landed. On `master`, run:

   ```sh
   bash .yukon/setup.sh && bash pareto/setup.sh
   python3 scripts/pin_gate_ledger_switch.py --check
   python3 scripts/activate_gate_ledger_switch.py --check
   python3 scripts/reference_operation_gate_caps_v7.py --check
   ```

2. The three private releases `reorg-records-<family>-v1` in
   `Layr-Labs/hash-smash-reorg-records` are published. An offline rebind from a fresh
   release snapshot reproduces the committed results and basis byte for byte with
   `deployable: true` (see [frozen reorg](../docs/PARETO_FROZEN_REORG.md)).
3. The repository secret `HASHSMASH_RECORDS_READ_TOKEN` (read-only, records repository
   only) and the configured provider's key are provisioned. The provider is
   `HASHSMASH_JUDGE_PROVIDER` (the same variable as the paired lanes): for `openai`,
   `OPENAI_API_KEY` with `HASHSMASH_OPENAI_MODEL=gpt-5.6-sol`; for `bedrock`,
   `AWS_BEARER_TOKEN_BEDROCK`. Any other provider value stops the accounting job. Verify
   by name; never print values.
4. The dev rehearsal in [frozen reorg](../docs/PARETO_FROZEN_REORG.md#dev-yukon-rehearsal)
   passed for one toy track per family. It must include one descriptor-less gate-ledger
   submission per family, with explicit model checks:
   - submit one clean synthetic fixture
     (`tests/fixtures/synthetic-gate-ledger-v1/`) and run it through the full live
     validity panel and accounting stage;
   - the dossier's `judge_configuration.judge.prompt_sha256` for every lane matches the
     prompt built from `paired-common-v2`, and for `lane_cost` from `lane-cost-v2` too;
   - the reviews treat time in `canonical-complete-hash-equivalents` under
     `hashsmash-gate-tm-v2`, never target compressions;
   - no lane re-prices the ledger, and the accounting job runs only for these jobs;
     inactive dev runs show it skipped.

   **2026-12-01 dev rehearsal outcome.** Every check above passed except one: the
   in-workflow live accounting call was **not exercised on dev**. The accounting stage
   runs only after the validity panel admits a submission, and the panel correctly found
   no synthetic fixture admissible under `paired-lanes-v1`. The v1 fixtures were refuted
   (a fixed start point, so their success probability is not over algorithm coins). The
   randomized v2 fixtures (`tests/fixtures/synthetic-gate-ledger-v2/`) are
   `not_evaluable`, because their score-critical random-mapping heuristic has no
   experimental support. The accounting client itself was validated by the 39-case
   accounting dry runs: Bedrock r5 ([provenance](../reorg/PROVENANCE.md)) and direct OpenAI
   `openai-r1`. Production verifies the live call on the first real gate-ledger submission
   after admission resumes. The accounting job fails closed: a provider or contract
   failure exits 3, and a rejection is an invalid result with findings.
5. Admission on the three tracks is paused and queued or running work is drained. The
   production inventory of AI-valid published packets still equals the frozen results,
   and its AI-invalid packets equal `pareto/retained-invalid/` (rebuild it with
   `scripts/build_retained_invalid_inventory.py --check` from a fresh snapshot). Any
   other submission with a published packet has no result and would stop the reorg. Add
   it first by the procedure in
   [submissions after the freeze](../docs/PARETO_FROZEN_REORG.md#submissions-after-the-freeze).

## Steps

1. On a fresh branch from `master`:

   ```sh
   python3 scripts/activate_gate_ledger_switch.py --check
   python3 scripts/activate_gate_ledger_switch.py apply
   git diff --stat   # exactly pareto/benchmark.json
   python3 -m unittest tests.test_gate_ledger_activation tests.test_gate_ledger_pipeline tests.test_frozen_pareto_results
   ```

   `apply` refuses a stale activated manifest. If `pareto/benchmark.json` changed after
   the merge, rerun `python3 scripts/activate_gate_ledger_switch.py build`, review the
   new artifact, and commit it before applying.

   Then run the full suites in the activated form, on the applied tree, before opening the
   PR. Every live job runs `pareto/setup.sh` as its "Check the trusted adapter" step, and
   it is the manifest's `setupCommand`, so a test that fails there fails every
   descriptor-less job, including the reorg baselines:

   ```sh
   bash pareto/setup.sh
   python3 -m unittest discover -s tests
   python3 scripts/validate_frontier_config.py
   ```

   All must pass. The tests accept only the exact committed activated form
   (`tests/manifest_forms.py`); a partially applied manifest fails them.
2. Open the activation PR with `yukon-unsafe`, get human review, and merge it.
3. Choose the replay order first. The reorg is one-shot per track (see
   [retries and re-runs](#retries-and-re-runs)), so it cannot be tried serially and then
   repeated in parallel. `paretoScope.replayOrder` defaults to `serial`, which runs one
   replay at a time across the batch in original submission order. `parallel` keeps the
   baseline-first barrier and halts new claims after any failure. With Yukon `671d5663` and
   the activated `runner.maxConcurrentWorkflows` of 8, replays of one parallel reorg on a
   track dispatch up to that cap without waiting for each other's runner pickup. Before
   that change (or on a track without a cap), each replay waited until every earlier replay
   on the track had been picked up, so overlap stayed near one run: on dev BLAKE3 (82 jobs,
   runs of about 27 s) serial took 82 minutes and uncapped parallel 57 minutes, at most two
   runs at once. Every frozen, retained-invalid and failed-submission replay depends only on
   committed bytes and its own descriptor, so the order does not affect any judgment. Use
   `parallel` unless the operator decides otherwise.

   The challenge owner then requests one track-scoped score-only reorg per family, one at
   a time, against the merged commit:

   ```json
   {"trackScope":"track","submissionScope":"all","paretoScope":{"scores":true,"validity":"unchanged","replayOrder":"parallel"}}
   ```

   The descriptor-less baseline takes the live gate path; its schema-3 draft template is
   reported as an invalid, unscored draft. `submissionScope: "all"` replays every
   non-cancelled submission, so the historical jobs split three ways:
   - an AI-valid published packet takes the frozen lookup and uploads the fetched
     `reorg-judgment-record` for Yukon's R2 archive;
   - an AI-invalid published packet (`valid: false`, null scores) matches its entry in
     `pareto/retained-invalid/<family>.json`. It returns `"scores": null` with the exact
     `derived_from` echo, and uploads a `reorg-judgment-record` built from the committed
     entry. There is no fetch, token or model call, and it stays `rejected`;
   - a `failed` submission never had a published packet. It gets a descriptor-less
     both-field job on the live gate path, and intake rejects its schema-3 claim before
     the judge or accounting step makes any provider call. Yukon then publishes it as
     `rejected` with the intake reason, instead of `failed`. That relabelling is expected
     (15 SHA-256, 2 SHA3-256, 3 BLAKE3). A replay whose candidate push fails again stays
     `failed`, which is Yukon's permitted skip for a packet-less candidate.
4. Verify per track: one tuple, or `null` for a retained-invalid packet, and the exact
   `derived_from` echo in every replay score; record artifacts match the release hashes
   or the committed invalid inventory; R2 archive provenance is complete;
   validity and human decisions are byte-for-byte unchanged; no provider call or
   candidate process ran in frozen jobs.

   The challenge owner cannot see R2 provenance: `GET /api/jobs/:id` is restricted to the
   job account, and the review endpoints show only the original judge run. A Yukon
   operator must confirm, for every replay job in the batch, that the job output records
   `provenance.artifactArchive.status = "complete"` with a key under the R2
   `workflow-artifacts/` prefix. Any `incomplete` row is a retry of that exact run, not a
   new reorg.
5. Restore admission only after all three tracks verify. New submissions then need
   `gate-ledger.json` and a schema-4 claim, and a Yukon CLI of **v2026.11.24-1 or later**
   (recommended: the latest, via `yukon update`). Older CLIs reject the activated
   manifest's `runner.artifactArchive` with `Invalid benchmark manifest: Invalid input`,
   so they cannot submit; the dev rehearsal hit this with v2026.11.18-2. Before
   restoring admission, ask the Yukon team whether the server can enforce a minimum CLI
   version for these tracks, so stale clients get an actionable error. Publish the solver
   announcement ([draft](../docs/announcements/2026-12-gate-ledger-scoring.md)), which
   states the minimum version, after its own review.

## Retries and re-runs

A retained descriptor carries the identities of the submission's **current** packet.
The frozen results and the retained-invalid inventory are keyed to the packets published
before the reorg.

- **A failed, unpublished reorg** leaves every packet unchanged. Correct the cause and
  request a new reorg with the same committed files.
- **After a reorg publishes, the files are spent for that track.** Each replay created a
  new current packet, so every descriptor in any later score-only reorg matches no
  entry. The first replay exits 3 and the batch fails closed without publishing; the dev
  rehearsal observed exactly this. A re-run or a rollback reorg on that track needs either
  frozen and retained-invalid files re-keyed to the new packets, in a reviewed change, or
  the inactive manifest, under which jobs carry no descriptor.

## Rollback

Before a reorg publishes, revert the activation commit in a new `yukon-unsafe` PR and
leave admission paused. After publication, the prior scores are history; a rollback
is a new reorg, not a revert of published results. Its source must be the inactive
manifest or re-keyed files (see [retries and re-runs](#retries-and-re-runs)).
