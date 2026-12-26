# CI artifact gate

## Intent and invariants

A binary becomes downloadable only after the blocking checks pass on its
full source SHA. A PR uses its head and a push uses its commit. The main
ruleset requires up-to-date PRs. A PR archive cannot authorize a deployment.

## Delivery contract

- CI records the actual checkout of every blocking test job. The `just ci`
  aggregate rejects missing, skipped, cancelled, failed or differently
  stamped results. Mutation and layout smoke checks remain advisory.
- The managed job tests the pinned distribution, source build and Go module.
  After the aggregate passes, `static-musl` builds both Rust executables and
  the stats helper, fetches the checksum-pinned managed distribution, runs
  the remaining release checks, and stages both deliveries before uploading.
  No intermediate binary archive is exposed.
- Use both seven-day artifacts from one successful CI run as described in
  [deployment](deployment.md). The two uploads are separate operations.
  Discard incomplete pairs and rerun a failed delivery on the same commit.
- The existing `build-candidate.yml` PR and manual triggers retain the
  fourteen-day `vpnctl-candidate-<sha>-linux-amd64` archive and its sidecar.
  Before upload, the job reads the latest matching `ci.yml` run, waits up
  to 45 minutes and verifies every required job, including partial reruns.
  PRs require the same source repository, SHA and PR number. Manual runs
  require a green main push or a matching same-repository PR for that
  feature branch. Missing results, a changed attempt or an API failure
  block upload. Retry the candidate after the corresponding CI run succeeds.

## Verification

- Run `actionlint` and `python3 -m unittest discover -s scripts/tests -p test_ci_workflow.py`.
- Confirm a failed or skipped check, wrong revision and superseded attempt
  cannot release binaries. Confirm a partial retry accepts prior successes.
- Verify both `source-sha.txt` and `SHA256SUMS` files and the candidate
  archive's `SOURCE_SHA`, inner checksums and outer `.tar.gz.sha256`.
