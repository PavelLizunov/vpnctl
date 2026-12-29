# Preparing a development build during edits

## Intent and invariants

Move compilation into the time spent editing. Use one explicit checkpoint
in a clean, task-owned Linux worker checkout. Keep the real workspace feature
set, generated-file checks, test execution and release provenance. Never
accept a preparation, test receipt or executable as proof for another commit.
No watcher, remote trigger, deployment or change to required CI jobs.

## Interface and data

Reserve the worker as usual. Use a separate checkout per task. With the
checkpoint committed and checked out there, run one preparation while editing
on the controller. Wait for it to exit before updating the worker checkout.

```sh
scripts/build-ahead prepare-tests "$(git rev-parse HEAD)"
# After checking out the final commit on that worker
scripts/build-ahead check "$(git rev-parse HEAD)"
```

The ignored tests in CI have their own prerequisites. Run each set on
the same final checkout with the same test profile and tools. Use the
project's pinned container image, trusted test catalog and checksum-verified
managed binary. These are separate commands, outside `just ci`.

```sh
final=$(git rev-parse HEAD)  # compare with the controller's expected SHA
bash crates/ssh/tests/support/sshd.sh --pull
scripts/build-ahead check-ssh "$final"
# With VPNCTL_TEST_TRUSTED_SOURCE_CATALOG provisioned as in CI
scripts/build-ahead check-catalog "$final"
# With VPNCTL_CORP_TEST_SING_BOX provisioned as in CI
scripts/build-ahead check-corp "$final"
```

`check-ssh` runs all three named SSH executables with their complete
ignored selections. A failure stops the sequence. The catalog and managed
runtime commands retain the corresponding CI test filters. Only run these
steps with the required test fixtures on a worker reserved for this task.

When a static build is needed, the corresponding commands are
`prepare-musl` and `build-musl`. Use the expected full commit ID from the
controller when dispatching remotely. Skip preparation on a busy machine,
for a brief edit or if the relevant build is already current.

Run one pair per needed output. The first step stays in the foreground
and can run in a second terminal. Do not copy the intermediate target,
approve a build from a preparation log or distribute anything from it.
Keep the ordinary worker reservation while the commands run. Release it
after collecting the exact results.

Use the pinned Rust and Cargo, Python 3.11+, just, GNU timeout,
util-linux flock and setpriv, and the ordinary verification tools on the
x86_64 Linux worker.
The workspace check still runs `just check` followed by `just ci`. Static
builds require the musl target, readelf and qemu-x86_64. Keep Docker, hosted
CI and all release gates. A successful local command only reports the
scope it executed.

## Verification checklist

- On the exact final revision compare named outcomes with a clean build,
  verify both embedded versions and run the loopback and AVX-less checks.
- Add, edit, rename and remove a migration. Check the compiled list against
  files on disk. Exercise with and without sccache.
- Change a test compiler flag inside the wrapper without renaming it.
  Compare the result against a clean rebuild and an unchanged repeat.
- Exercise dirty or switched checkouts, concurrency, compiler failure,
  interruption and an empty cache. Run `python3 -B scripts/test_build_ahead.py`.
- Account for the queue, toolchain setup, transfer and duplicated compiler
  time before choosing whether to prepare.

<details>
<summary>Reuse and recovery</summary>

Cargo owns fingerprints in the local target. Use the same path, toolchain,
platform, flags and profile. Use fresh task storage if timestamps or native
inputs are unreliable. Never share a writable target across worktrees.
The test path uses the existing `ci-test-rustc.sh` with sccache and mold
when both are present. The static path uses the existing CPU baseline,
compiler cache and final `just build-release`. Both paths reset inherited
compiler wrappers, keep incremental compilation off and export the exact
`VPNCTL_BUILD_SHA`. Cargo checks the code again after a checkout. The
static verifier checks both binaries even with a conflicting runtime SHA.

Cargo 1.101.0 treated a change inside the test wrapper as fresh when the
path was unchanged. In a separate checkout add `-C force-frame-pointers=yes`
to the test link invocation and repeat
`cargo test --locked -p vpnctl-core --lib --no-run` with that wrapper.
The output still matched the old program. A clean rebuild of that package
on the same path produced different bytes. For local checks the helper gives
Cargo a temporary link whose name includes a digest of the script, Rust and
Cargo identities and the sccache, mold, ld.mold and cc tools present on the
worker. The path stays stable on an unchanged repeat. Local commands reject
CI shard settings. Static programs never use this test wrapper.

On the same revision, changing RUSTFLAGS, the test debug profile or the
target from GNU to musl produced three new core test programs. Only the
musl program lacked an interpreter. Restoring the original inputs selected
the original bytes without recompilation and all 17 tests ran successfully.

An isolated workspace with the real core crate and its locked packages
exercised the preparation command five times. Changing a compiler flag
inside the wrapper changed all three resulting programs. The unchanged
repeat compiled nothing. Its three files matched the clean rebuild of
that crate byte for byte. Restoring the script restored all three original
digests. All 21 tests ran separately on each version. A separate verbose
Cargo invocation confirmed that even an empty CARGO_ENCODED_RUSTFLAGS
removed both CPU options from the musl compiler command. The preparation
rejected that environment with status 2 before invoking a compiler.

Check a clean worktree, HEAD and its worktree-specific log around each
command, including a branch switch away and back. Refuse index entries
marked assume-unchanged or skip-worktree because they can hide edits
from Git status. Disable Git replacement objects and directory search via
CDPATH. Reject even an empty exported
CARGO_ENCODED_RUSTFLAGS, which would take priority over the specified
CPU limits. Git locking is advisory.
Do not edit the worker checkout in parallel. A competing invocation in that
checkout exits 75. A preparation has at most two commands of 30 minutes each.
Cancellation propagates through GNU timeout, including controller death
via Linux parent-death notification. The supervisor retains the lock and
stays alive through the two-second grace period so timeout can stop the
rest of its process group even when Cargo exits immediately. This covers
ordinary build descendants, including a grandchild ignoring TERM. Shared
daemons running in their own sessions have their own lifetime. Let the
worker return to idle, check its checkout again and run the complete
final commands even after a cache miss.

A Cargo target runner configured as `/usr/bin/true` can report success
without executing any tests. Use the native runner `/usr/bin/env` for the
worker test profile. Require a nonempty successful Rust test summary from
`just ci` and from each separately selected test command. Keep the command's
failure status even when a previous executable passed. This is a guard
against silent runners and empty selections. The workspace command still
selects all targets and must finish every recipe successfully.

SQLx embeds migrations at compile time. A new file was missing from the
ordinary build's list of inputs. Watching the directory alone let Cargo
invoke rustc but sccache still supplied a library with 90 entries instead
of 91 in 0.35 s. The inventory build script watches the directory and adds
a hash of sorted length-delimited SQL names and bytes to rustc arguments.
Adding a file, changing its content or name, removing it and returning to
the earlier state gave the expected list. An unchanged repeat took 0.20 s
with zero compiler invocations. The regression test reads the files again
at execution time independently of the macro.

As a negative control, run the old test executable once against a disposable
checkout after adding a SQL file. It failed with exit 101 and counts 90
and 91. Running Cargo on that checkout and again after removal rebuilt
one package each time. The test passed in 9.55 and 9.57 s respectively.
The next unchanged invocation took 0.27 s with zero compilation lines
and ran the test again.

</details>

<details>
<summary>Historical comparison on the Linux worker</summary>

Across 50 first-parent changes through `b3719e7a`, 16 changed only daemon
among daemon, crates, cli, the root manifest, lockfile and vendor. This was
still 16 at `ff4f3e0a` and 17 at `8ca25afb`. A daemon edit can still affect
several test executables, embedded assets and the binary version.
The normal dependency tree at `ff4f3e0a` includes the same nine direct
workspace libraries in both CLI and daemon. Their manifest edges are
unchanged at `8ca25afb`. The two programs read `VPNCTL_BUILD_SHA` in
their entry points. Treat an unchanged Git tree as insufficient for reuse.

Replay change 465 in order, `2ea75719`, `91732bf6`, the intervening
integration `241cfdcb` and `5857d0d4`. The final tree is the tree of
`dc2df286`. Git recorded 4,975 seconds between first and last edits, with
283 seconds after the integration. Another 935 seconds passed before the
hosted workflow was created. It took 822 seconds, with the first runner
starting after 3 seconds. Integration delay includes human activity.

For the focused experiment use
`cargo test --locked -p vpnctl-protocols -p vpnctl-kernels --all-targets`
with the existing wrapper. Each comparison starts with an empty target and
compiler cache, a populated dependency registry and three compilation jobs.
Times are single observations in seconds, omitting the pauses between edits.

| Preparation | Before final | From final | From first | Final compilations |
| --- | ---: | ---: | ---: | ---: |
| None | 0 | 60.44 | 60.56 | 185 |
| Cargo fetch | 0.31 | 61.38 | 61.84 | 185 |
| Library tests only | 58.78 | 4.39 | 63.34 | 2 |
| All selected tests, --no-run | 59.31 | 3.04 | 62.52 | 1 |

All 546 results and all five executables matched byte for byte. No hits
occurred in the cold sccache. Cargo reused the compiler outputs in place.
The last pair used 144.95 and 149.05 worker CPU seconds including preparation
and about 437 MB of target storage each. Without sccache and mold the
ordinary run took 60.35 s from the final edit. Names and outcomes matched,
but the linked executables differed. These are focused results. The full
workspace check remains mandatory.

Repeating with identical copies of a 3,850,240 byte sccache and empty
targets gave six cache hits and zero misses in each run. All five programs
contained the mold 3.1.0 marker. Wait fell from 58.46 to 3.05 s, total time
changed from 58.57 to 60.71 s. Early compilation took 57.49 s. Both runs
used the same worker compiler wrapper. Existing sccache entries alone
could not move the cost of building the test programs off the final path.

The historical test job did not export VPNCTL_BUILD_SHA. At that time the
shared core read it. On one fixed tree, successively leaving the variable
unset, setting it to the full revision, keeping it unchanged and removing
it gave 0, 4, 0 and 4 compilation lines. The number of programs equal to
the initial five was 5, 1, 1 and 5. All 546 tests still ran every time.
With a full revision at each checkpoint the cold comparison took 61.13 s
versus 6.36 s from the final edit, with four final compilations after the
59.42 s preparation. The new command always sets the revision.

</details>

<details>
<summary>Separate holdout changes on a warm Linux worker</summary>

Populate a new target at the starting revision in both arms. Fetch the
required package versions before timing, supply the revision at each step
and run the same tests including execution on each final revision.
Screen and dependency sequences span adjacent merges with distinct tasks.

| Changes | Early, s | Final wait, s | From first, s | Final compilation lines | Passed / ignored |
| --- | ---: | ---: | ---: | ---: | ---: |
| Dashboard, `8120ed73` to `0e40c06f` to `91af3ec2` | 70.80 | 156.71 → 144.87 | 156.79 → 215.78 | 7 → 7 | 1030 / 0 |
| HTTP, SSH and version, `437259cc` to `85eed942` to `5afa72d9` | 65.29 | 76.15 → 21.69 | 76.24 → 87.10 | 161 → 4 | 69 / 11 |
| One daemon edit, `b3719e7a` to `47adbb93` | 0.48 | 103.25 → 95.37 | 103.31 → 95.93 | 1 → 1 | 1037 / 0 |

Every pair matched on all test names, results and executable bytes.
An inner subprocess repeating one daemon test is counted only once.
The dashboard compiled the same seven packages twice. Final compilation
took 70.88 versus 70.26 s. On the daemon-only change preparation compiled
nothing, and the final compiler took 62.77 versus 62.58 s. In both cases
the apparent gain was almost entirely variation in test runtime. Skip
preparation on these warm paths. Only the dependency pair showed clearly
less compilation, from 65.56 to 11.14 s, with around 10.5 s of remaining
test execution each time.

</details>

<details>
<summary>Full workspace checks and separate test jobs</summary>

The original `just check` and `just ci` on `8ca25afb` took 681.68 s after
the last change, with 4,128 passes and 19 ignored tests. Replay the three
adjacent merges `b14e5283`, `02df062a`, `8ca25afb` with the same build
changes applied to each. The two comparisons below end on exactly the
same local fixture commit `0f84cd98`. There is one new inventory test.
All previous named outcomes were preserved. Both arms used a fresh
target and compiler cache on Linux with registry packages available.

| Phase in seconds | Final only | After preparation |
| --- | ---: | ---: |
| Early check and test compilation | 0 | 299.76 |
| Final cargo check | 126.04 | 42.41 |
| HA script tests | 73.33 | 56.35 |
| Clippy | 45.47 | 46.35 |
| Final test compilation | 172.60 | 98.06 |
| Test execution | 238.87 | 237.91 |
| All steps from the last checkout | 663.03 | 487.93 |
| From the first checkout without editing pauses | 663.11 | 788.45 |
| Worker CPU including early work | 1476.78 | 1841.48 |

Totals also include checkout, startup, target cleanup checks, the generated
map and CSS checks, formatting and dependency audit. Both final invocations
passed all five Cargo commands, 4,129 tests and the same 19 ignores across
70 executables. All 70 matched byte for byte. Outer harness summaries count
each case once, excluding 25 nested test invocations. Cargo reported 365
compilation lines normally and 364 early plus three on the final version.
Target sizes were 4.98 GB each. Compiler cache sizes were 74 and 130 MB.
The cache process can expire during test execution, so its ending counters
cannot measure total workspace hits. The timing difference of 17 s in the
HA tests is not attributed to compilation. No tests were waived.

The merges were 594 s apart at the last step. Only 49 s separated the
previous merge and the actual last code edit. Completing all preparation
with only 49 s available would increase the estimated final wait to
738.69 s even on a ready worker. Skip this step if the final edit is near.
The second successful reservation waited 6,133 s and started in 5 s.
If the worker arrives after the last edit, go straight to the final steps.

After the full check, building the three SSH test programs without running
them took 1.96 s with the same wrapper. Switching to the same script by
its original path triggered 11 compilation lines, ten sccache misses and
75.50 s of work. All three files changed. Restoring the wrapper path
selected the original three files with no compilation in 1.55 s.
The separate commands keep the full test profile, wrapper identity and
per-checkout target for this reason. Execution still requires the actual
fixtures. Public CI jobs, prerequisites and release checks are unchanged.

</details>

<details>
<summary>Static build and identity check</summary>

Use the same reserved Linux worker, Rust and Cargo 1.101.0, sccache 0.23.0,
mold 3.1.0 for tests and just 1.60.0. This worker had four CPUs and
6 GiB of RAM. The first reservation expired after an hour. The next
waited 3,891 s with 5 s of startup. Installing the isolated Rust toolchain
took 16.3 s. Four binary tool archives totalled 27.7 MB in 3.35 s and the
initial Git bundle was 11.84 MB in 1.91 s. A reservation served multiple
comparisons. Queue and machine setup times are separate from the table.

The commits `47adbb93` and `ff4f3e0a` have the identical tree `7062f564`.
Changing only the embedded revision in the existing target led to two
Cargo compilation lines in 23.43 s. The CLI changed from
`0.10.0+47adbb9` to `0.10.0+ff4f3e0`. The daemon reported each full SHA
and its own executable digest. Both files changed. The second pair exactly
matched the clean build of `ff4f3e0a`. Static linkage, the conflicting
runtime SHA, both AVX-less version checks and loopback health passed.
Always run the final build and provenance checks on the actual commit.

On the sequence `64f01b24`, `b3719e7a`, `ff4f3e0a` the last change
affected the daemon. Both executables matched the clean pair byte for
byte for every variant. Each started with an empty release target and
compiler cache. CPU includes the cache process and OS in the guest.

| Library preparation | Early, s | From final, s | From first, s | CPU, s | Final compilation lines |
| --- | ---: | ---: | ---: | ---: | ---: |
| None | 0 | 347.17 | 347.25 | 1,033 | 344 |
| All optimized | 329.83 | 142.28 | 472.23 | 1,369 | 11 |
| Exclude vpnctld | 182.94 | 229.56 | 412.61 | 1,251 | 118 |
| Defer daemon optimization | 252.73 | 140.84 | 393.89 | 1,096 | 11 |

Excluding the daemon changed dependency features. There were 62 matching
package/version lines across the two compilations. Keep the full graph
and change only the daemon package's optimization level during cold
preparation. No binary is linked by that step. The final command has
the ordinary profile. This trades about 47 extra worker seconds for
206 seconds less waiting when the early work fits in the editing window.
Applying the override to a current optimized target instead wasted
51 seconds at the same revision. If a daemon executable already exists
the helper uses the ordinary optimized profile for early libraries too.
Its presence never skips the final build or any verification.

</details>
