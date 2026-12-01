# GP MBT driver

This directory contains the test generator and oracle for the GP TEE Internal
Core API model. The GP Maude specification lives in `../tee-formal-spec`; the
CA and TA that execute tests live in `../../optee/optee_test`. The driver does
not implement GP API behavior.

## Layout

```text
catalog/    GP requirement cards, mappings, schema, and bindings
maude/      driver semantics and LTL goals
oracles/    checks for individual GP requirements
profiles/   bounded API and argument choices
runtime/    generation, model replay, and comparison
tools/      catalog migration, PDF audit, and coverage reports
```

- `catalog/gp-requirements.json` records source-backed GP requirement cards.
  `catalog/source-card-map.json` links them to the archived source records, and
  `catalog/objective-bindings.json` states which part of each card a test exercises.
- `profiles/*.json` contains finite API and argument choices. A profile does
  not prescribe call order. `profiles/toy-domain.json` is the default profile when
  `--candidates` is omitted.
- `runtime/generate.py` combines a profile with a Maude goal, searches for witness
  traces, and writes the suite and CA command stream. `maude/toy-driver.maude` maps
  calls to the GP model. `maude/mbt-*.maude` and `maude/*_goal.maude` define the search
  state and goal predicates. `maude/gp-objectives.maude` is generated from the card
  catalog and bindings; edit those inputs instead of the generated file.
- `runtime/model_adapter.py` replays a generated suite through the GP model and records
  allowed observation traces. `runtime/compare.py` checks the CA trace against those
  traces. `runtime/requirement_check.py` dispatches the separate GP card checks in
  `oracles/*_requirement.py` and `oracles/crypto_requirement_check.py`.
- `tools/migrate_requirements.py` validates and updates the card catalog.
  `tools/audit_source_parts.py` reviews PDF section headings, and
  `tools/requirement_coverage.py` aggregates completed runs. These tools are not on
  the normal test execution path.

## Running a test

The runner expects this layout under one root directory:

```text
optee_mbt/
  formal_model/driver/
  formal_model/tee-formal-spec/
  formal_model/maude-bin/bin/maude
  optee/
  scripts/run_toy.sh
```

The OP-TEE tree also needs the MBT build helpers in `optee/build`, the MBT
CA/TA in `optee_test`, cross-compilers, a built QEMU, and guest boot images.
`run_toy.sh` uses Python 3 and `pexpect`. Set `ROOT` to the root directory if
it is not the script's parent directory.

Run a single reviewed goal with a new run ID:

```sh
ROOT=/path/to/optee_mbt \
  /path/to/optee_mbt/scripts/run_toy.sh digest-extract-01 \
  --goal digest-extract \
  --requirement-case GP131-TEE_DigestExtract-extract_stream \
  --watch-binding op \
  --candidates /path/to/optee_mbt/formal_model/driver/profiles/digest-extract-sha256.json
```

Results go to `formal_model/results/runs/<run-id>/`. Read `input/suite.json`
for the generated calls, `expected.json` for the GP model's allowed traces,
`actual.jsonl` for the CA's observations, and `summary.json` for the verdict.
Each run also preserves the model queries, boot logs, and source snapshots.
A passing scoped card check is not a claim that every case in that GP clause
has been tested.

## Changing a requirement or goal

Check the GP PDF before changing a card. Record its section, page, applicable
state, and the public fields that can actually be checked. Add a binding only
for the covered portion. Keep the GP rule semantics in `tee-formal-spec`; do
not encode an OP-TEE result as the expected outcome in a goal predicate.

After editing cards or bindings, regenerate the source mapping and check the
catalog:

```sh
python3 formal_model/driver/tools/migrate_requirements.py --sync-map
python3 formal_model/driver/tools/migrate_requirements.py --check
```

Use `--check --audit-pdf` when the GP PDF evidence archive is available.
`--import --force` rebuilds the catalog from the archived records and can
overwrite card edits; it is not part of the normal update path.
