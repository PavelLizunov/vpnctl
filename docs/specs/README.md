# Specifications and operating contracts

Start with the [operator guide](../guide.md) for workflows and the
[project map](../CODEBASE_INVENTORY.md) for code, schema and routes.
These documents describe requirements and verification. Check the
[release notes](https://github.com/PavelLizunov/vpnctl/releases) for shipped changes.

- [Project contracts](#project-contracts)
- [Build, CI and dependencies](#build-ci-and-dependencies)
- [Controller, storage and recovery](#controller-storage-and-recovery)
- [Admin interface and access](#admin-interface-and-access)
- [Server setup and maintenance](#server-setup-and-maintenance)
- [Providers, billing and replacements](#providers-billing-and-replacements)
- [Subscriptions, clients and routing](#subscriptions-clients-and-routing)
- [Protocols and transports](#protocols-and-transports)
- [Availability and diagnostics](#availability-and-diagnostics)
- [Traffic and limits](#traffic-and-limits)
- [Alerts and messaging](#alerts-and-messaging)
- [Boosty](#boosty)
- [VPNRouter and assistants](#vpnrouter-and-assistants)
- [Corp portal and companies](#corp-portal-and-companies)
- [Corp policy](#corp-policy)

## Project contracts

- [Architecture](architecture.md)
- [Agent workflow (review / test-writer / gates)](agent-workflow.md)
- [Admin UI quality](admin-ui-quality.md)
- [Deployment](deployment.md)
- [Migration & client compatibility](migration-compatibility.md)
- [Backup & restore](backup-restore.md)
- [Abuse detection (three-layer visibility model)](abuse-detection.md)
- [Commercial operations runbook (RU)](commercial-operations.md)
- [CLI inventory changes and failure reporting](cli-correctness.md)

## Build, CI and dependencies

- [Preparing a development build during edits](build-during-edits.md)
- [CI artifact gate](ci-artifact-gate.md)
- [Dependency security backports](dependency-security-backports.md)
- [Dependency security gate remediation](dependency-security-remediation.md)
- [Maintained date dependencies](maintained-date-forks.md)
- [Comprehensive Service Performance & Pipeline Optimization](pipeline-performance-optimization.md)
- [Scheduled PR maintenance delivery](scheduled-pr-maintenance.md)

## Controller, storage and recovery

- [Backup reliability and VPN check coverage (RU)](backup-assurance.md)
- [Configuration-only backups](configuration-only-backups.md)
- [Cooperating controllers](controller-ha.md)
- [Controller observations from VPN servers](controller-observers.md)
- [Opt-in history retention](history-retention.md)
- [Outbound HTTP clients](http-clients.md)
- [Public base URL for user-facing links](public-base-url.md)
- [Traffic rollups and retention](stats-retention.md)

## Admin interface and access

- [Admin authentication](admin-auth.md)
- [Server deletion from the admin UI](admin-server-deletion.md)
- [Operator server identity](admin-server-names.md)
- [Admin UI tab loading and state](admin-ui-tab-loading.md)
- [Users by server](admin-users-server-view.md)
- [Editorial icon refresh](editorial-icons.md)
- [Operator provisioning readiness and single-artifact delivery](operator-provisioning-delivery.md)
- [Operator workflows for protocols, deployment, traffic and delivery](operator-qol.md)
- [Request-local render inputs](request-render-inputs.md)
- [Start tickets for operation SSE endpoints](sse-start-tickets.md)

## Server setup and maintenance

- [Managed sing-box on a prepared CentOS Stream 9 node](centos9-prepared-sing-box.md)
- [Reliable autodeploy and truthful server readiness](deploy-readiness-quality.md)
- [Managed firewall ports](managed-firewall-ports.md)
- [Managed sing-box 1.14.2 security upgrade](managed-singbox-security-upgrade.md)
- [Defaults for newly registered VPN nodes](new-server-defaults.md)
- [Server callsigns and hosting providers](server-callsigns.md)
- [Pause maintenance for a retired server](server-maintenance-pause.md)
- [New server protocol defaults](server-protocol-defaults.md)
- [Server protocol web settings (R3-08)](server-protocol-web-settings.md)
- [Atomic server registration](server-registration-concurrency.md)
- [Server security maintenance](server-security-maintenance.md)
- [Verify an already-installed deploy key](setup-existing-deploy-key.md)
- [SSH user on the server setup page (RU)](setup-ssh-user.md)
- [Independent direct and jump SSH access](ssh-access-status.md)
- [SSH and deploy lifecycle defect fixes](ssh-deploy-defect-fixes.md)
- [SSH monitoring through a shared jump host](ssh-monitoring-bursts.md)
- [Add-server wizard: SSH keys without a password](wizard-key-only.md)
- [SSH user in the add-server wizard (RU)](wizard-ssh-user.md)

## Providers, billing and replacements

- [Clouding VPS replacement](clouding-replacement.md)
- [Multi-Currency Exchange, Dynamic Pricing & Financial Math](currency-exchange.md)
- [Provider hints for verified Auto selection](provider-auto-hints.md)
- [Provider balances](provider-balances.md)
- [Order a first VPS in vpnctl](provider-first-vps.md)
- [Low traffic during automatic VPS replacement](replacement-background-traffic.md)
- [VPS replacement through an SSH gateway](replacement-ssh-failover.md)
- [SSH readiness after a VPS replacement](replacement-ssh-readiness.md)
- [Server billing and responsive layout (RU)](server-billing.md)
- [Metered server rental](server-metered-billing.md)
- [Automatic ServersCamp replacement](serverscamp-autoreplacement.md)
- [ServersCamp Simple VPS replacement](serverscamp-replacement.md)
- [Serverspace vStack VPS replacement](serverspace-vps-replacement.md)

## Subscriptions, clients and routing

- [AWG3 Delivery in VPNRouter Subscriptions](awg3-vpnrouter-subscription.md)
- [Client 2-hop VPN chains](client-detour.md)
- [Client node metadata](client-node-metadata.md)
- [Desktop VPNRouter subscription policy](desktop-subscription.md)
- [Optional direct IPv6 for VLESS Reality and gRPC servers](direct-ipv6.md)
- [One-link Hysteria2 device profile](hysteria2-device-subscription.md)
- [Verified Hysteria2 in VPNRouter app-config](hysteria2-vpnrouter.md)
- [Mihomo YAML subscription](mihomo-subscription.md)
- [Mobile egress distribution](mobile-egress-distribution.md)
- [Mobile exit selection (RU)](mobile-selection.md)
- [Google traffic via a dedicated hop (superseded proposal)](s5-google-flow-hop.md)
- [Server subscription audience](server-subscription-audience.md)
- [Chain-Capable S5 Subscription](singbox-chain-subscription.md)
- [Confirmed TCP outages hide subscription routes](tcp-subscription-suppression.md)
- [VPN access by subscription plan](user-vpn-entitlement.md)
- [VPN identity rotation](vpn-identity-rotation.md)

## Protocols and transports

- [AmneziaWG 2.0 and 3.1](amneziawg2-3.md)
- [Managed DNSTT through SSH](dnstt-integration.md)
- [Hysteria2 on a forwarded UDP port](hysteria2-public-port.md)
- [Mieru](mieru.md)
- [Client/server protocol parity](protocol-parity.md)
- [Retire legacy VPN protocols](protocol-retirement.md)
- [RF DPI / DNS / SNI Hardening](rf-dpi-dns-sni-hardening.md)
- [Self-signed TLS certificate pinning (D7-03)](self-signed-tls-pinning.md)
- [TrustTunnel](trusttunnel.md)
- [TurnRelay exit profiles](turnrelay.md)
- [VLESS gRPC over authenticated TLS](vless-grpc.md)
- [VLESS Reality XUDP](vless-xudp.md)
- [VMess WebSocket over TLS](vmess.md)
- [Persisted WireGuard peer addresses (D7-02)](wireguard-peer-addresses.md)

## Availability and diagnostics

- [Cheburcheck: targeted external observations](cheburcheck.md)
- [VLESS assurance on the affected client route](client-route-protocol-assurance.md)
- [Client VPN status in the fleet view](client-transfer-availability.md)
- [Current TCP path availability and incident evidence](current-path-availability.md)
- [Dashboard availability list](dashboard-availability-list.md)
- [Service startup and first complete dashboard](dashboard-first-read.md)
- [On-demand DNSTT availability](dnstt-on-demand-assurance.md)
- [Live VPN fleet in the admin dashboard](live-fleet.md)
- [Monitor recovery and shutdown](monitor-runtime-recovery.md)
- [Private network vantage checks](private-vantage-checks.md)
- [Protocol Assurance and Alert Coverage](protocol-assurance.md)
- [Production Protocol Assurance Runner](protocol-assurance-runner.md)
- [UDP VPN availability in the admin UI](udp-admin-availability.md)
- [Operator VPN checks](vpn-field-checks.md)

## Traffic and limits

- [Full node traffic and hoster quotas](full-node-traffic.md)
- [Full server traffic on every admin surface](full-traffic-everywhere.md)
- [Live connection telemetry](live-connection-telemetry.md)
- [One read-only telemetry sweep per sing-box node](telemetry-sweep.md)
- [Cumulative Per-User Traffic Accounting](traffic-accounting-v2.md)
- [Bounded writes for traffic counters](traffic-counter-batches.md)
- [Per-user speed on sing-box nodes](user-bandwidth.md)
- [User traffic limit mutations](user-traffic-limits.md)

## Alerts and messaging

- [Current server context on alerts](alert-server-context.md)
- [Subscription refresh observations](subscription-refresh-alerts.md)
- [Telegram delivery](telegram-delivery.md)
- [Telegram monitoring triage](telegram-monitoring.md)

## Boosty

- [Boosty author dashboard in the admin](boosty-author-dashboard.md)
- [Per-user speed from Boosty tiers](boosty-bandwidth-tiers.md)
- [Boosty bookmarklet origin](boosty-bookmarklet-origin.md)
- [Boosty Income, P&L Overview & 1-Click Quick Connect](boosty-income-and-connect.md)
- [Durable Boosty sessions and trustworthy automatic provisioning](boosty-session-reliability.md)
- [Boosty delivery and user management](boosty-user-management.md)

## VPNRouter and assistants

- [VPNRouter assistant steps](vpnrouter-assistant-steps.md)
- [VPNRouter setup assistant](vpnrouter-assistant.md)
- [VPNRouter app-config client detour](vpnrouter-chain-app-config.md)
- [Voluntary periodic VPNRouter HTTPS probes](vpnrouter-periodic-probes.md)
- [Voluntary connection reports for VPNRouter](vpnrouter-quality-reports.md)
- [VPNRouter source-backed diagnosis](vpnrouter-source-diagnosis.md)
- [NINA assistant access](nina-assistant.md)
- [Suflyor setup assistant](suflyor-assistant.md)
- [Suflyor P100 Telegram approval](suflyor-p100-telegram.md)
- [Suflyor P100 shared inference gateway](suflyor-p100.md)

## Corp portal and companies

- [Independent corporate companies](corp-companies.md)
- [Corp companies implementation contract](corp-companies-implementation.md)
- [Corp diagnostics bridge v1](corp-diagnostics.md)
- [Readable Corp diagnostics](corp-diagnostics-readable.md)
- [Corp interface consistency](corp-interface-consistency.md)
- [Corp launch artifact delivery](corp-launch-delivery-build.md)
- [Corp launch compatibility with the actual live base](corp-live-base-integration.md)
- [Corp portal usability and diagnostic deletion](corp-portal-usability.md)
- [Corp route labels](corp-route-clarity.md)
- [Corp rule categories](corp-rule-categories.md)
- [Corp editable telephony contract, 2026-11-16](corp-telephony.md)

## Corp policy

- [Corp portal delivery runbook](corp-policy-delivery.md)
- [Corp egress proof preparation](corp-policy-egress-preparation.md)
- [Corp exit observation lifecycle](corp-policy-egress.md)
- [Corp Business server eligibility](corp-policy-eligibility.md)
- [Corp implementation findings (historical)](corp-policy-findings.md)
- [Corp browser and reader HTTP contract](corp-policy-http.md)
- [Corp managed-runtime CI gate](corp-policy-managed-verification.md)
- [Corp operator web controls](corp-policy-operator.md)
- [Corp policy portal](corp-policy-portal.md)
- [Corp owned sing-box probe runtime](corp-policy-runtime.md)
- [Corp policy storage contract](corp-policy-store.md)
- [Corp portal browser verification](corp-policy-ui-verification.md)
- [Corp policy wire foundation](corp-policy-wire.md)

## Adding a specification

Before implementing a non-trivial feature, write a short specification
(`<feature>.md`, about 30–50 lines) using these three sections. Link it
once in the relevant topic above and commit it alongside the change.

```markdown
# Spec: <Feature Name>

## 1. Intent & Invariants
- What: <1-2 sentences on what changes and why>
- Invariants: <strict guarantees that must never break>

## 2. Interface / Data Contract
// Only public structs, enums, functions, error types

## 3. Verification Checklist (Definition of Done)
- [ ] Happy path: <expected behavior>
- [ ] Edge/Failure case: <timeout, network drop, OOM guard>
- [ ] Tests passed on the designated target
```

Verify each fix by showing that its regression test fails with the defect
present and passes after the correction.
