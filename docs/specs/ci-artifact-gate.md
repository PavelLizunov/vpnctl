# CI artifact gate

## Intent and invariants

Build once per CI run, alongside the tests. Keep binaries on their original
runner until the blocking checks pass for the full source SHA. A PR uses its
head and a push uses its commit. The main ruleset requires up-to-date PRs.
Only a successful main push can authorize deployment.

## Delivery contract

- Every blocking job records its checkout. The `just ci` aggregate rejects
  missing, skipped, cancelled, failed or differently stamped checks. Mutation
  and layout smoke tests remain advisory. Keep the complete workspace test
  command, the separate trusted catalog test and all real cluster faults.
- Run the isolated adapter suite on the blocking `cargo fmt --check` host
  after verifying its checkout, even if formatting fails. Keep backup,
  Mobile and script regressions on the `cargo check` host. Neither job
  waits for the other. Split the discovered real
  cluster tests across five isolated runners. Each group must be nonempty,
  every case must run exactly once, and all five results must pass both
  the aggregate and delivery gates. Keep the original fault timeouts.
- `managed-node-artifacts` tests the Go module and builds the pinned source.
  The blocking `e2e` job verifies the pinned distribution and runs the
  [managed probes](corp-policy-managed-verification.md) with the daemon
  dependencies already compiled for the SSH suite. No binaries move between
  runners. Both jobs must pass at the checked SHA.
- In parallel, `static-musl` builds the daemon, CLI and stats helper, fetches
  the pinned distribution, checks AVX-less startup and loopback health,
  and stages both deliveries.
  Before either upload, check the successful aggregate and all its inputs
  in **this CI run**, with the expected SHA and attempt. A timeout, failed
  check, mismatched revision or API error blocks both uploads. No intermediate
  archive is exposed.
- Use both seven-day artifacts from one successful CI run as described in
  [deployment](deployment.md). Discard incomplete pairs. Retry **all failed
  jobs** together, including the release job, or rerun the full workflow.
  Partial retries inherit only unsuperseded successes from this run.
- For same-repository PRs touching build inputs, CI calls
  `build-candidate.yml` after both uploads.
  It verifies both artifact IDs, digests and manifests, then packages the
  same four checked executables in the fourteen-day
  `vpnctl-candidate-<sha>-linux-amd64` archive and its sidecar. No second
  compilation or separate runner waiting for CI. Forks get no candidate.
- Manual dispatch still builds independently, including after artifact expiry.
  It requires a successful main push or a matching same-repository feature PR
  at the exact SHA. Recheck the latest matching run just before upload.

## Parallel work and compiler caches

- Assign cluster cases by measured duration. Discover new cases even without
  a timing hint. Keep the real worker sleep fence on the first host.
- Four isolated hosts run `cargo test --workspace --all-targets`. Cargo's
  target runner assigns whole programs by measured duration. Keep the two
  daemon unit programs separate from admin smoke. The inventory host
  owns source diagnosis. The fourth host takes all unassigned programs,
  including new targets. No test filters, thread counts or timeouts change.
- Record each program by its full Cargo filename including the build hash
  (the daemon library and binary share a name). Report execution only after
  success. Each host compares discovery with the full JSON artifact plan from
  the same Cargo invocation. Stop parsing at the successful build-finished
  event. Only the assigned host needs to link and execute a test. Others
  still type-check it and emit dependency information and metadata. Unknown
  compiler arguments fall back to the full build. Never fabricate executables.
  Both the branch-required `cargo test` and the `just ci` aggregate check
  identical inventories, four nonempty groups and exactly one execution
  per program. These Git and Python checks run independently on
  `ubuntu-slim` and both must pass before delivery.
  The separate trusted catalog test runs
  once on the first host without the runner. Local Cargo commands are unchanged.
- Workspace, SSH and Corp tests share the workspace feature set, dependencies
  and test profile. Omit debug symbols while preserving assertions and overflow
  checks. Only the first workspace test host saves caches. Key the additional sccache
  storage by platform, toolchain and workspace inputs including migrations
  and embedded assets. Omit the workspace runner variable only from the
  compiler cache process so unsharded jobs can reuse the same libraries.
  Report cache statistics on each host. Use mold for test executables only. Always
  run the tests. Release builds use neither this wrapper nor its cache.
- Keep a separate sccache directory for musl release libraries. Match the
  platform, toolchain, release flags and input tree, including migrations and
  embedded assets. Leave binary crates out of the cache. The CLI and daemon
  embed the commit at compile time and register it before parsing arguments.
  The first registration or read freezes the displayed version. A missing
  stamp or a library used without an entry point reports `+unknown`.
  Verify the full daemon commit and binary digest through `--ha-artifact`,
  in addition to checking CLI and health versions with a conflicting runtime
  environment. These checks apply to the PR package and both CI branches.
- Start Ubuntu package installation and the static Go helper before Rust
  setup. Wait on the job-local lock and require successful exits, module
  verification and all tools before the release build.
  Install the pinned Chromium headless shell alongside
  the Corp page export. Wait for both commands in each pair and fail on
  either error. Run diagnostics alongside the portal and operator scenarios
  in separate browser contexts. Keep the same screenshots and report order.

## Test database setup

Inventory and daemon integration tests and the daemon's `#[cfg(test)]` fixtures
can cache an empty SQLite image per test process. Apply the checked-in
migrations through 0089 once. Reject an image containing the inventory
identity table. Give each case a private file at its original path and run
the normal inventory open, including checksum validation, WAL and a fresh
identity from migration 0090. Create users and keys separately for each case.
Never replace an existing file. Creation, permissions, migration and restore
tests keep their direct setup. No image enters the build cache.

## Corp request timeout

Only the workspace test jobs set `VPNCTL_TEST_CORP_VIRTUAL_TIME=1`. The stalled
request test pauses Tokio time on the first body read, after login and
authorization. It checks the 15-second deadline and resumes the clock before
querying SQLite. The mandatory Corp browser job runs the same test with real
time on the same SHA. Both runs require the body read, HTTP 408, security
headers, a generic Russian error and an unchanged revision. Keep the
20-second outer timeout in both modes.

## Verification

Run actionlint and the CI workflow regression tests. Reject failed, missing,
foreign and superseded job evidence. Exercise partial retries and a failed
upload. On GitHub compare test counts, times and overlap, check both
`source-sha.txt` and `SHA256SUMS` files and verify the candidate's `SOURCE_SHA`,
inner checksums and outer archive digest.
