# Managed sing-box on a prepared CentOS Stream 9 node

## Intent and invariants

A server that already runs the controlled sing-box build on CentOS Stream 9
must accept the same Deploy, user changes and artifact refreshes as a Debian
node. Keep the existing Debian and Ubuntu package path, shared TLS safeguards,
log handling, SSH jail, artifact checks, service checks and rollback. This is
not an RPM installer. Other kernels and the security inventory stay unchanged.

## Interface and data contract

- Detect CentOS 9 using the node's OS release data. Do not select this mode
  merely because apt or dpkg is missing. No new inventory or client fields.
- The operator prepares a systemd unit, sing-box user and group, work directory,
  regular root-owned mode 0755 /usr/bin/sing-box outside RPM ownership at or above the
  declared minimum, with V2Ray API support. Version strings use three numeric components and
  an optional -vpnctl.N suffix. Provision OpenSSL, logrotate,
  fail2ban-server, fail2ban-systemd and python3-systemd with DNF. Permit the
  requested inbound in firewalld separately. Stop if prerequisites are missing.
- On this platform skip APT package installation and package holds, including
  on artifact refresh. Use the same signed-off controller artifacts, checksum
  verification and apply sequence as before. Preserve the APT hold on Debian.

## Verification

- Run shell fixtures for platform detection, valid and incomplete preflight,
  an old binary, RPM ownership, and package hold selection. Keep the Debian
  tests intact. Check POSIX shell syntax.
- On an isolated prepared node verify initial provisioning, artifact installation,
  a second deploy, SSH jail, service, loopback stats and end-to-end HTTPS.
  Withhold client publication on failure. Restore the prior service or hide
  its profile if an operational check fails.
