# Frozen Pareto score reorganization

This is an inactive, offline-preparation contract for the historical SHA-256,
SHA3-256 and BLAKE3 score-only reorganization. It does not authorize a Yukon
request, repository release, secret change, or challenge activation.

## Frozen identity and file contract

Each track has one canonical JSON file under `pareto/frozen-results/`, validated
by `schemas/frozen-pareto-results-v1.schema.json` and
`scripts/frozen_pareto_results.py`. The checked-in files are `frozen`: 511 SHA-256,
208 SHA3-256 and 114 BLAKE3 entries, 833 in total. That is the 800 frozen on
2026-11-24 plus 33 submitted from 2026-11-24 to 2026-11-30 (see below), which is
every AI-valid published packet at the 2026-12-01 admission pause. They are the lookup index that
the workflow reads from the dispatched checkout. Each entry's `policy` binds
`hashsmash-offline-ledger-basis-v1`
([basis](../pareto/frozen-results/offline-ledger-basis-v1.json), SHA-256 `b47cd549…`)
and `hashsmash-conservative-reorg-engine-v2`
([engine v2](../scripts/conservative_reorg_engine_v2.py), SHA-256 `fc750fae…`). The
scores are engine outputs on independently verified offline ledgers or conservative
floors, not judge-prompt outputs. The record ZIPs and per-release manifests are not
committed: they are fetched from the private release at lookup time and verified
against the hashes in these files. Provenance is in [reorg/PROVENANCE.md](../reorg/PROVENANCE.md).

Rebuild and verify the committed bytes offline, without a token, from the
consolidated results and a saved release snapshot:

```sh
python3 scripts/rebind_frozen_reorg_results.py --consolidated <final-results> \
  --snapshot <release-snapshot> --output <new-dir> --require-downloads --v2-root .
```

It must reproduce the three results files and the basis byte for byte, report
`deployable: true`, and confirm that each published `records-release-manifest.json`
is the rebound one.

### Submissions after the freeze

The inventory is fixed at the 833 submissions above. A descriptor for any other
AI-valid submission matches no entry, so the lookup fails before any records fetch
and the replay job exits 3: the reorg stops instead of scoring it. The rebind also
fails if a release contains an asset missing from the results or vice versa.

The 33 post-freeze submissions (21 SHA-256, 12 BLAKE3; none on SHA3-256) were added
by the same method as the 800:

1. Export the public inventory and keep the earlier rows unchanged.
2. Rebuild each submission's evidence from its candidate commit. The original
   production workflow dossiers were also fetched read-only, and each one verifies
   against its published `dossierSha256`.
3. Compute the pinned-engine K floor and the accepted-unit risk scan.
4. Resolve the flags. All 8 new SHA-256 r39 entries and 820db8f6 are class U, because
   they charge generation at the 575,000-operator halt cap, so they take corrected
   floors.
5. Derive and independently verify tightened ledgers.
6. Consolidate with `scripts/consolidate_post_freeze_reorg.py`, which adds those
   records without changing any of the 800 or their published bundles:

   ```sh
   python3 scripts/consolidate_post_freeze_reorg.py --base <final-results-20261129> \
     --storage <offline-reorg storage> --supplement <post-freeze storage> --output <final-results-20261201>
   ```

7. Upload the new record ZIPs, replace the two changed release manifests, and rerun
   the rebind on the new consolidated directory. Its basis binds
   `post-freeze-supplement.json`.

Every further post-freeze submission repeats these steps in a new reviewed PR: the
basis hash changes, so the switch pins and these results files change too. Keep
admission paused on the three tracks from the snapshot until activation.

### Invalid and failed submissions

A score-only reorg with `submissionScope: "all"` stages every submission that is
neither cancelled nor deleted. Yukon's `paretoReplaySelectionPredicate` is `true` for
`all`, and `"successful"` is refused for Pareto. The frozen results cover only
AI-valid published packets, and two other kinds of submission are replayed as well.

**AI-invalid published packets** (status `rejected`, `validity.valid: false`, null
scores: 319 SHA-256, 28 SHA3-256, 52 BLAKE3) keep their validity, so each job carries
a descriptor with `valid: false`. The original both-field result has
`hasScores = true`, so Yukon issues the descriptor. Without an entry the lookup would
exit 3, and a failed job on a candidate with a published packet fails the whole batch.

`pareto/retained-invalid/<family>.json` (schema `hashsmash-retained-invalid-v1`,
canonical JSON) lists each such packet by the full original identity: submission,
candidate key, packet, and the score and validity evidence with `valid: false`. It
also records the original null scores and validity reason. When a descriptor has
`valid: false`:

- it must match exactly one entry of that file, with every identity field equal;
- the job writes `"scores": null`, the exact `derived_from` echo, and metrics naming
  the inventory and record hashes. Yukon requires an explicit `null` for a score-only
  job and republishes the packet unchanged as `rejected`;
- `reorg-judgment-record` holds `<submission>.retained-invalid.json`, the canonical
  JSON of `{schema_version, track, inventory {path, sha256}, entry}`. It is
  deterministic from committed bytes and is never empty;
- nothing is fetched, the step gets no records token, and no model is called.

An unknown or mismatched invalid descriptor exits 3 like an unknown valid one. A
`valid: true` descriptor never reads this file, and a `valid: false` one never reads
the frozen results.

Rebuild or check the inventory from a saved public-API snapshot
(`subs-<benchmark>.json` per track):

```sh
python3 scripts/build_retained_invalid_inventory.py --snapshot-dir <snapshot> [--check]
```

The builder refuses any rejected packet that is AI-valid, scored, unpublished or
human-decided. It also refuses any invalid entry that is in the frozen results. The
committed files come from the 2026-12-01 snapshot taken at the admission pause.

**Failed submissions** (15 SHA-256, 2 SHA3-256, 3 BLAKE3) never had a published
packet. Each gets a descriptor-less both-field job, which takes the live gate-ledger
path. Intake rejects their schema-3 claims (the gate track requires schema 4 and
`gate-ledger.json`) before the judge or accounting step makes a provider call. Yukon
then publishes them as `rejected` with the intake reason, which is the expected
relabelling. A replay whose candidate push fails again stays `failed`, because Yukon
permits a packet-less candidate to fail. The workflow does not see the original
submission identity: the branch and commit name a fresh execution ID.

The lookup key deliberately uses only original identities issued by Yukon before
the new execution: `benchmark_id`, original `submission_id`, `candidate_key`,
original selected `packet_id`, and every field of the original score and validity
evidence objects (including `valid`). Destination identities are echoed but are
not lookup keys. This assumes the public authenticated submission response exposes
the complete current packet identities described by Yukon's Pareto contract.
Worker B should confirm that assumption when building the files; missing public
fields must stop preparation rather than be guessed.

Each result records the selected accounting method, `time_log2`,
`memory_log2_bytes`, the final two-objective score tuple, exact scoring-policy and
prompt identities, and the private release asset identity and SHA-256 for the
submission's complete record ZIP. Duplicate identity objects are invalid.

## Private records release

Suggested private repository: `Layr-Labs/hash-smash-reorg-records`. Use one
immutable release tag such as `hashsmash-pareto-reorg-records-v1`.

The release contains:

- canonical `records-release-manifest.json`, whose asset ID, name and SHA-256 are
  pinned in every track results file;
- one ZIP asset per original submission, named `<submission UUID>.zip`;
- no provider credentials, GitHub tokens, or unrelated private material.

The release manifest is a closed canonical object with repository, release ID,
tag, and rows containing `submission_id` plus the ZIP asset's ID, name and
SHA-256. The workflow first verifies GitHub's release ID/tag and asset listing,
then the manifest hash and binding, then the selected ZIP hash. It never extracts
or executes the ZIP.

Provision a read-only fine-grained token as repository secret
`HASHSMASH_RECORDS_READ_TOKEN`, limited to metadata/content reads for only the
private records repository. The secret name is recorded in the inactive policy
file and can be changed only through a reviewed workflow/policy version. The
secret is mapped only into the frozen fetch step; live intake, participant
execution, live judge steps, score staging and artifact upload do not receive it.

The dedicated artifact is named `reorg-judgment-record`. Each active Pareto runner
selects that exact name in `runner.artifactArchive`, independently of its
authoritative `scoreArtifactName`, so Yukon can copy the record ZIP to R2.
Keep each record ZIP below Yukon's 50 MiB artifact limit and verify that the R2
`workflow-artifacts/` prefix has no expiration rule.

The private release is only the storage and fetch source; the read token protects
retrieval, not the content. Each fetched record (derivation, ledger, floor and
verdict) is intentionally published as the job's public `reorg-judgment-record`
workflow artifact, available through standard discovery, and Yukon archives it to R2.

## Inactive v8 switch

`pareto/reorg-policies/hashsmash-gate-cap-v8-retained-v1.json` pins the v8 prompt,
the v7 scoring-policy document used by that prompt, and the v6 operation-cap
table. It also carries the exact
`paretoPolicies.scoring.retained_result = "yukon-retained-result-v1"` overlay.
The active `pareto/benchmark.json` intentionally lacks that marker.

Activation would make descriptor-bearing historical score-only jobs bypass live
candidate and judge work, return the frozen tuple with the exact `derived_from`
echo, and upload the matching record. Descriptor-less baselines and future
submissions continue through the live pipeline. Do not apply the overlay until
the frozen files, private release, integrated v8 live-policy support, Yukon
backend, and dev rehearsal have all been reviewed.

## Gate-ledger evaluator switch

`pareto/reorg-policies/hashsmash-gate-ledger-v1-retained-v1.json` supersedes the
v8 switch above, which stays byte-for-byte but is no longer accepted by the adapter.
It holds both the frozen-result lookup and the new live gate-ledger scoring behind
one activated scoring envelope, so activation needs no second reorg. The envelope
(`activated_scoring` in the switch file) is the `hashsmash-gate-tm-v2` policy in
`collision-gates-v2` units plus the two markers:

```json
{"id":"hashsmash-gate-tm-v2","definitionSha256":"47e05e27…","scoreMetric":"normalizedTimeMemoryLog2","sourceCostModelId":"collision-gates-v2","timeUnit":"canonical-complete-hash-equivalents","memoryFormulaId":"mib-floor-log2-v1","objectives":[…],"reorg_policy":"hashsmash-gate-ledger-v1-retained-v1","retained_result":"yukon-retained-result-v1"}
```

The exact activation change is the committed
[activated manifest](../pareto/activation/benchmark.json); see
[activation](../pareto/ACTIVATION.md).

The file pins, by SHA-256, the scoring policy
`scoring-policies/hashsmash-gate-ledger-scoring-v2.json`, the ledger schema
`hashsmash-gate-ledger-v2`, the engine `scripts/gate_ledger_engine.py` and its d23bcbe8
primitives, the v7 cap table (v6 plus verified floating-point and hash caps; see
[operation gate caps v7](./OPERATION_GATE_CAPS_V7.md)), the v4 claim schema, and the
accounting judge (module, prompt `gate-ledger-verify-v3`, review schema v2, Sol output
contract and strategy). The switch ID is unchanged; it has never been active, and its
pins moved from the v1 scoring files to v2. `frozen_result_scoring` names the offline
ledger basis (as `scoring_policy`) and conservative engine v2 (as `prompt`) that the
frozen entries bind; the pin script refuses to write it unless both files hash to the
bound values. Regenerate or check the
pins with `python3 scripts/pin_gate_ledger_switch.py [--check]`; any pinned byte change
alters the track configuration hash.

What activation changes, for SHA-256, SHA3-256 and BLAKE3 only:

- Yukon transports the activated envelope with every job. The adapter accepts exactly
  the base (inactive) envelope or the activated one; the v8 envelope is refused.
- Descriptor-bearing jobs (the reorg's historical replays) are classified by
  `scripts/frozen_pareto_results_v2.py` and take the frozen lookup. That module reuses
  every v1 validator and fetch unchanged, binding entries to `frozen_result_scoring`.
- Descriptor-less jobs (new submissions, baselines) take the live gate-ledger path on a
  gate track (`pareto.gate_ledger.track_for`), whose configuration hash differs
  from the inactive track:
  1. intake: claim schema version 4 with `gate-ledger.json`; the engine validates schema,
     cap identity, citation hashes and arithmetic, and the claim must equal its result.
     Any failure is an intake rejection.
  2. judge: the paired validity review, unchanged. Score-only descriptor-less jobs skip
     it, because validity is not requested.
  3. accounting (new workflow job): GPT-5.6 Sol through the provider selected by
     `HASHSMASH_JUDGE_PROVIDER`, as for the paired lanes: `openai` (direct Responses API,
     `gpt-5.6-sol`) or `bedrock` (`us.openai.gpt-5.6-sol`). Any other value fails closed.
     It makes one attempt with an 1800 s timeout and accepts or rejects with findings. A
     reject is an invalid result whose reason is the blocking findings; a provider or
     contract failure exits 3. Only the selected provider's step runs, and it receives only
     that provider's secret (`OPENAI_API_KEY` or `AWS_BEARER_TOKEN_BEDROCK`).
  4. score: the engine result on the accepted ledger, in `collision-gates-v2`
     canonical complete-hash units, projected by `hashsmash-gate-tm-v2`.
- With the inactive manifest, every scoring path is unchanged: `hashsmash-scalar-tm-v1`
  in `collision-frontier-v5` target compressions. The workflow's classification step
  returns `retained=false` and `gate_ledger=false`, so the accounting job is skipped
  and no job receives an accounting provider secret.
- Poseidon is unaffected.

Merging this inactive code still changes configuration hashes: `verifier/*.py` is
hashed into every track configuration and `scripts/pareto_pipeline.py` and
`pareto/*.py` into every Pareto track configuration. See
[activation](../pareto/ACTIVATION.md#yukon-unsafe-labels) for the labels.

## Dev-Yukon rehearsal

Use toy/dev tracks and do not reuse production identities.

1. Owner drains queued/running work on the chosen dev track and pauses admission.
2. Operator publishes a test-only private records release, installs a
   repository-scoped read token, fills a frozen dev results file, and pins the
   reviewed source commit whose dev manifest carries the activated envelope.
3. Owner requests one track-scoped score-only reorg against the full track name or
   UUID:

   ```json
   {"trackScope":"track","submissionScope":"all","paretoScope":{"scores":true,"validity":"unchanged","replayOrder":"parallel"}}
   ```

   Choose `replayOrder` before this request: the frozen files are spent once the
   reorg publishes, so the same track cannot be replayed again in the other order
   without re-keyed files (see [activation](../pareto/ACTIVATION.md#retries-and-re-runs)).
4. Operator verifies the baseline took the descriptor-less live path; every
   historical job took the frozen path; score artifacts contain one tuple and the
   exact descriptor echo; record artifacts match the release hashes; Yukon R2
   provenance reports a complete archive; validity and human decisions are
   byte-for-byte unchanged; and no provider call or candidate process ran in the
   frozen jobs. R2 provenance is visible only to a Yukon operator, who checks
   `provenance.artifactArchive.status = "complete"` in every replay job's output.
5. Owner verifies atomic publication and the paused post-reorg state, then resumes
   the previous dev configuration or opens admission explicitly. On any mismatch,
   leave the track paused, preserve the failed batch, correct the source/release,
   drain, and start a new reorg. An unpublished failed batch leaves the packets
   unchanged, so the same files can be reused; after a publication they must be
   re-keyed to the new current packets.

Repeat separately for one toy track per family before any production proposal.
Only one reorg may run for the challenge at a time.

## Minutes and concurrency estimate

The replay corpus is 1,252 candidate runs plus three track baselines:

- 833 frozen lookups (511 SHA-256, 208 SHA3-256 and 114 BLAKE3);
- 399 retained-invalid records (319, 28 and 52);
- 20 historical failures (15, 2 and 3) on the live path, which stop at intake.

A frozen or retained-invalid run has two sequential Linux jobs: classification, then
fetch (or record build), stage and upload. A historical failure runs the five live
jobs, but they end at intake without a provider call. GitHub bills each job with
minute rounding, so budget roughly 2–3 billed minutes per run, about 2,500–3,800
Linux minutes, plus a small baseline allowance. A conservative five-minute-per-run
ceiling is about 6,300 minutes.

Yukon permits only one challenge reorg at a time and runs each track's baseline first.
With the default `replayOrder: "serial"` it then runs one historical replay at a time
in original submission order. `replayOrder: "parallel"` claims replays concurrently and
stops new claims after any failure. With Yukon `671d5663` and the activated
`runner.maxConcurrentWorkflows` of 8, replays of one parallel reorg on a track dispatch up to
that cap without waiting for each other's runner pickup. Without the cap, a replay waited
until every earlier replay on the track had been picked up: the dev rehearsal on 82 BLAKE3
jobs (runs of about 27 s) measured 82 minutes serial and 57 minutes uncapped parallel, at most
two runs at once, which is about 21 or 15 hours for the 1,252 replays. Each workflow still runs classification and lookup sequentially. Concurrency,
network latency and GitHub queue time affect wall-clock duration but not this
execution-minute estimate.
