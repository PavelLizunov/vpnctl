# OpenSSH for monitoring on Debian 12 amd64

Optional. For controllers where fresh SSH handshakes dominate CPU. Leave
unset on hosts already running a current system client. Only pinned,
cancellable monitor reads opt in. The service keeps its original PATH.
Key discovery, passwords, deployment, firewall sync and HA executors keep
using system programs. See [monitor semantics](../../docs/specs/ssh-monitoring-bursts.md).

## Assemble and check

On a trusted Docker host, from a reviewed checkout, in a fresh private
output directory outside Git, set `out` to an absolute output filename.

```sh
scripts/monitor-ssh/package > "$out" &&
scripts/monitor-ssh/test "$out" &&
sha256sum "$out"
tar -xOf "$out" packages.tsv
```

Use the digest from that successful build. Compare all package versions and
hashes with the installed manifest before updating. Do not downgrade a
package or accept a changed digest at the same version without investigation.
The builder uses the Debian archive keyring and fresh signed trixie,
trixie-updates and trixie-security indexes in a disposable container.
It downloads the client and dependencies together. The private loader
checks the linked libraries and does not replace the host loader or
isolate all system configuration, NSS or dynamically loaded modules.
Use only with trusted host configuration. Do not set LD_LIBRARY_PATH for
the daemon. The container base digest is pinned and should be reviewed
when refreshing the build environment.

## Stage and enable

Keep the previous release, the original service drop-in (if any) and its
checksum for rollback. Use authenticated transfer for the archive, the
reviewed stage script and the template. On the controller run as root,
using the independently recorded digest from the builder.

```sh
scripts/monitor-ssh/stage "$digest" < "$out"
```

The command refuses an existing release. For an unchanged digest verify
the existing SHA256SUMS and permissions instead of reinstalling. Keep
the entire path owned by root and unwritable by the service. Check the
new absolute executable as the service user with `-V`, then with a
verified direct and jump configuration. Check that both clients in a
jump load the versioned libraries. Confirm rejected pins on an isolated
fixture. Check host key policy, fresh authentication, timeout and
cancellation. Never put credentials in the package or validation output.

Render `monitor.conf.in` by replacing `@SHA256@` with the digest. Install
the result atomically as root, mode 0644, at
`/etc/systemd/system/vpnctld.service.d/60-monitor-ssh.conf`. Verify that
the environment file does not override it. When no deployment or write
operation is in progress, run `systemctl daemon-reload` and
`systemctl restart vpnctld`. Check health, actual client selection, fresh
direct and jump checks, poll coverage and CPU for the whole service.
This setting is a trusted deployment input. Use only a reviewed absolute
path made of letters, digits, slash, dot, underscore and dash.

## Maintenance and rollback

System APT upgrades do **not** service this bundle. The controller
maintainer must repeat the package check with each security maintenance
pass and upon advisories for any component listed in `packages.tsv`.
Rebuild the whole set, repeat verification and stage a separate directory.
If updates cannot be maintained, revert to the system client.

For any regression restore the previous drop-in, or remove only this
drop-in for the system client, then reload and restart as above. Verify
health and another full poll. Keep installed directories until old
processes have exited. A failure after dispatch is never retried through
another client. An interrupted switch requires checking the actual
service environment and process state before taking further action.
