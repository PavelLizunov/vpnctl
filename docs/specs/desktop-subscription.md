# Desktop VPNRouter subscription policy

## Intent and invariants

An operator can restrict one node's profile delivery to desktop VPNRouter
clients reporting at least a minimum managed sing-box version. The policy is
optional and keeps existing subscriptions unchanged until enabled on a node.
Grants, node configuration, and credentials already delivered remain valid.

## Contract

- Server Setup accepts a minimum managed core version such as
  `1.14.4-vpnctl.4`. An empty value clears the filter. A changed value
  is audited and takes effect on subsequent requests.
- The stored value and the client header share the canonical
  `major.minor.patch-vpnctl.revision` format: three dot-separated decimal
  components (no leading zeros, within the existing numeric bounds) and a
  nonzero decimal fork revision.
- Eligibility compares all four numbers numerically in order
  (`major`, `minor`, `patch`, `revision`); the minimum is inclusive. A client
  reporting exactly the minimum, a newer base version, or a newer fork
  revision (for example `-vpnctl.10` against `-vpnctl.9`) qualifies. An older
  client, or any malformed stored/client value, fails closed and omits the
  node.
- The device-ID endpoint requires an active grant and single values for
  `User-Agent`, `X-VPNRouter-Platform`, and `X-VPNRouter-Core-Version`.
  The first User-Agent product identifies the edition, optionally followed by
  its app version. `VPNRouter` supports `windows`, `macos`, and `linux`.
  `VPNRouterBusiness` supports `windows`. Product names are ASCII
  case-insensitive. DNSTT profiles additionally require the `dnstt-v1`
  capability. Ineligible requests and ordinary token subscriptions omit the
  restricted node.
- Client headers describe the selected local runtime. They are client claims
  and can be reproduced by other callers holding the device token.

## Verification

- [ ] A client at the minimum, on a newer base, or on a newer fork revision
  receives the restricted profile.
- [ ] Matching and newer clients receive byte-identical profiles. The `.9` to
  `.10` case fails if exact matching or textual comparison is restored.
- [ ] An older, missing, duplicate, malformed, mobile or non-VPNRouter request
  omits it.
- [ ] Token subscription formats omit it while retaining unrestricted profiles.
- [ ] Invalid policy input leaves the saved value intact. Clearing it restores
  ordinary delivery.
