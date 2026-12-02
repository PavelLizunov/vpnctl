# Server callsigns and hosting providers

## Intent & invariants
- A new wizard node gets one recognizable 4–6 letter English word. Its provider is separate operator metadata; it is never appended to subscription labels. No IPs, country, counters or protocol names in generated callsigns.
- Never bulk rename existing nodes. IDs, grants, URIs, credentials and existing labels do not change as a result of release. An explicit name edit still applies on subscription refresh.

## Interface & data
- Step 1 suggests three free names from a fixed vocabulary and allows another draw without losing the form. The underlying selector also works without JavaScript. The operator supplies the rental provider, not the IP network owner. Older pre-release forms without either field can still continue; a free name is selected for them and the provider can be set in Setup.
- Suggestions do not reserve names. Before the first SSH operation the daemon claims the chosen word with a per-inventory process lock. Competing registrations, technical IDs and manual renames honor the same lock. Cancellation or process exit releases it without an inventory row. Registration rechecks the choice under the inventory write transaction and commits name, provider, server settings and audit together. A taken choice or exhausted vocabulary fails explicitly; no silent substitution. Case-insensitive comparison includes custom labels and technical IDs (including the new node’s own ID). Existing non-vocabulary names stay compatible.
- Setup allows an audited provider correction without renaming the node, altering subscription bytes or changing deployment. No-op edits do not add audit rows. No database migration.

## Verification
- Exercise collisions, simultaneous registration, rollback, provider edits and no-op audits in temporary SQLite databases. Verify the form, no-password flow, selection carried through registration and existing subscription regressions. Production smoke reads the form and existing named node without adding a test server.
