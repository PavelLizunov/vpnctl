# vpnctl — agent contract

Linux-only Rust control plane for self-hosted VPN infrastructure (CLI + daemon +
admin UI, SSH-first, no node-side agent). Canonical repo
https://github.com/PavelLizunov/vpnctl, default branch `main`. `README.md`
describes the product; standing contracts live in `docs/specs/`; deferred work
lives in `BACKLOG.md`. This is the ONLY standing agent instruction file —
operational history lives in git history, not in a memory file.

## Product north-star

- Single operator; no multi-tenancy, no RBAC. Users are assumed maximally
  low-tech: for EVERY protocol the operator must be able to hand them ONE
  artefact (one QR / one URL / one file) that works on import without any user
  action. Server-side key generation is the default; anything assuming
  user-side key generation must ship a server-generated default.
- The web admin UI is the ONLY operator surface; the CLI is automation /
  scripting / disaster recovery. Nothing ships CLI-only — every operator action
  needs a web button.
- The add-server wizard (paste IP + root password → fully hardened node) is the
  flagship feature; do not degrade its end-to-end promise.

## Where work runs

- Run project builds and compiled tests remotely. Use the existing HomeLab
  `linux-worker` (VM 101) for on-demand builds and tests. Follow the
  [worker and CI workflow](docs/specs/agent-workflow.md#remote-builds-and-tests)
  to acquire the worker and check out the exact commit.
- Keep the owner's workstation and `harness-test` for editing, formatting,
  checks that do not compile code, and coordinating remote work. If a suitable
  HomeLab worker is unavailable, use GitHub Actions. GitHub Actions CI
  (`.github/workflows/ci.yml`, `ubuntu-latest`) is required for every PR.
- `git push` publishes to GitHub (`origin`); fetch goes to GitHub only. Verify
  `git remote -v` before pushing; never assume where `origin` points.
- Production daemon = VM 119 `vpnctld` (LAN `192.168.0.236`, Tailscale
  `vpnctld`). Admin UI `http://vpnctld/admin/`, health `/api/v1/health`.

## Work safely (shared tree, multiple sessions)

- One task branch + one worktree per task; use a dedicated worktree for
  main-bound work and never switch the shared tree to `main` for it.
- Never switch, clean, reset, stash, or stage another session's files. Stage
  explicit paths only, never `git add -A`.
- Re-check `git branch --show-current` before every commit and after any pull;
  a "Merge … into <branch>" line in pull output is a red flag you are not on
  the branch you expect.
- Each worktree keeps its own `target/`; do not share build dirs between
  worktrees.

## Change review workflow (BLOCKING)

1. Before committing code, run an independent review-agent (it sees ONLY the
   diff and returns findings; fix `critical` + `important`). When a new
   public API meets the rule in [Tests](#tests), its spec-tests are written by a
   test-writer-agent that sees ONLY the spec, never the implementation. Prompt
   templates and the full gate list:
   `docs/specs/agent-workflow.md`.
2. Push the committed task branch, then run `just check` and `just ci` on the
   worker at the exact SHA. Record the five canonical Cargo check exit codes.
   If a recipe fails, run individual checks as needed to record their status.
   When the worker is unavailable, use the
   [draft PR workflow](docs/specs/agent-workflow.md#publishing-for-github-actions-validation)
   to run the checks in GitHub Actions.

   ```sh
   cargo check --workspace --all-targets
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace --all-targets
   cargo deny check
   ```

   Run `cargo fmt --all` before committing.

3. After push, watch CI to completion: `gh run watch <id> --exit-status`; red →
   `gh run view --log-failed` → fix. Never stack new commits on unresolved red
   CI — the next commit is either its hotfix or waits.
4. Docs-only changes still require fmt-check and the applicable CI gates. A
   hotfix may skip the review-agent ONLY if all three hold: ≤ 5 lines, exactly
   one surface touched, no output pinned by byte-equality tests changes.

CI additionally runs gitleaks and three Docker-backed SSH suites:

```sh
docker pull lscr.io/linuxserver/openssh-server:latest
cargo test -p vpnctl-ssh --test e2e_sshd -- --ignored --nocapture
cargo test -p vpnctld --test subprocess_ssh_e2e -- --ignored --nocapture --skip subprocess_ssh_root_roundtrip
cargo test -p vpnctl-ssh --test spec_password_auth -- --ignored --nocapture
```

## Tests

An ordinary change adds no test. Add one only when the failure would harm
people, money, data, privacy or access, or stop the service, and no existing
test would catch it. Prefer extending an existing test. Before keeping a new
test, break the protected behavior and confirm the test fails. Do not add tests
that only search source or documentation text.

The byte-level compatibility tests required below still apply.

## Release build

Release build is static musl: `just build-release`
(`cargo build --release --target x86_64-unknown-linux-musl`). The historical
zigbuild / glibc-2.36 path is retired. Changes to protocol rendering should
also run `just mutants-protocols` when the mutation tooling is installed
(advisory in CI, not blocking).

## Architecture invariants (cannot be violated)

- Kernel (node daemon) × Protocol (wire format) are orthogonal: adding either
  should take one new file + one registration line in `crates/kernels/src/registry.rs`,
  leaving core/ssh/crypto/inventory/daemon untouched. Deviations need explicit
  justification.
- Protocol rendering must not own mutable inventory state; state belongs to the
  inventory/daemon layers and per-server secrets arrive via `RenderCtx`.
  Secret-bearing protocols declare their own server secrets
  (`Protocol::server_secret_specs`) — never keep a central hard-coded protocol
  secret list.
- Every inventory mutation writes an `audit_log` row (audit on actual mutation
  only — no no-op audit spam).
- No `unwrap()` / `expect()` / `panic!()` in production paths (tests may use
  them); no `unsafe`; no `openssl-sys` / `native-tls`. Lints are centralized
  in the workspace `Cargo.toml` — do not add per-crate `#![deny]`.
- Compatibility contract: existing clients keep working byte-for-byte.
  `share_link` / `/sub` / `/api/v1/app/config` output changes require
  byte-level regression tests that fail on a planted mutation. See
  `docs/specs/migration-compatibility.md`.

## Mobile entrances and exits

- Read [Mobile selection](docs/specs/mobile-selection.md) and the
  [operations guide](scripts/mobile/README.md) before changing Mobile routing,
  monitoring, inventory integration or failover. The suffix ` Mobile` marks an
  ingress. Different protocols on one physical exit still count as one exit.
- For each account keep all entrances' primary and reserve exits disjoint,
  including during failover. Never assign an auto-recreated server as a new
  exit or reserve. Drain existing healthy sessions under the documented rule.
  Preserve required detours. If distinct verified exits run out, block the
  unmatched profile. Never duplicate an exit or fall back to direct traffic.
- Run `scripts/mobile/test`. For routing changes also run the isolated lab,
  verify account-level ownership and test HTTPS with a dedicated service
  account. The dashboard alone cannot prove uniqueness.

## Secrets, live state, deploy

- Do not expose live secrets or data (inventory, DB contents, subscription
  URLs/tokens, SSH keys, admin passwords, deploy credentials) in chat, commits,
  logs, tests, or reports. Access production data only through approved
  operational procedures. Use placeholders in tests/examples; run gitleaks on
  the diff before push.
- Live state is OUTSIDE the repo: `/var/lib/vpnctl/inv.db`,
  `/etc/vpnctl/vpnctld.env`, `/opt/vpnctl/{vpnctld,assets}`, deploy key
  `/var/lib/vpnctl/.ssh`. Do not hand-edit `target/` or generated artifacts.
- Backups are critical: `inv.db` holds every subscription identity. Any
  destructive operation or migration needs a tested restore path — see
  `docs/specs/backup-restore.md`.
- Deploy verified prebuilt artifacts from one revision using
  [the deployment contract](docs/specs/deployment.md), then
  `sudo systemctl restart vpnctld`. Code changes that affect production
  behavior are NOT live until deployed and verified on the affected surface.
- Deploy-key invariant: every server visible in `/admin/servers` must have
  vpnctld's deploy pubkey in `root@<host>:~/.ssh/authorized_keys`. Never expose
  a server to users or create production grants until deploy-key reachability
  is verified; missing authorization leads to incomplete rollout — detect and
  surface it explicitly.
- Operator-action policy: alerts, error messages, and UI copy must never tell
  the operator to SSH anywhere. The daemon performs the action itself or shows
  a web button; when truly impossible, say so and point at the hoster's
  console.
- Behind a reverse proxy, set `VPNCTLD_TRUSTED_PROXIES` in
  `/etc/vpnctl/vpnctld.env`; every proxy block targeting vpnctld must
  authoritatively set `X-Real-IP` and the site config must strip any
  client-supplied value first. See `docs/specs/deployment.md`.

## Definition of done

For durable operational automation, include the maintainable source, unit
templates, tests, policy and recovery steps in the same reviewed project
change. Keep secrets and live state out of Git. A local operations directory
or a running service alone is insufficient. Report the repository revision,
what is actually deployed, and any differences before closing the task.

Scoped diff; the gates pass with recorded exit codes; target-specific checks
proven or explicitly marked not-run; secret scan clean; pre-existing failures
reported separately. For a production deploy additionally: binary backup
(`sudo cp -a /opt/vpnctl/vpnctld /opt/vpnctl/vpnctld.bak-<tag>`), systemd
active, health 200, UI/version verified. A local commit is not a live release —
report `local`, `main`, and `production` state separately.

## Specs and backlog

Non-trivial features start with a one-screen micro-spec in `docs/specs/`
(Intent & Invariants → Interface/Data contract → Verification checklist),
committed alongside the code. Standing contracts: architecture, agent-workflow,
admin-ui-quality, deployment, abuse-detection, migration-compatibility,
backup-restore. Deferred work and known workaround debt live in `BACKLOG.md`.
