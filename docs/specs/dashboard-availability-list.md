# Dashboard availability list

## Intent and invariants

- Show one linked row for every inventory server on each dashboard tab.
- Put servers needing attention first. Keep the existing per-transport counts,
  measurement scope, and status rules.

## Interface and data contract

- The list retains the inventory order within each priority. Healthy TCP and
  fully verified UDP nodes appear after the nodes needing attention.
- Each row identifies its provider and address, plus its configured name when
  available. It links to the server's availability details.
- TCP and UDP appear separately. The row shows short check times when samples
  exist and UDP coverage when applicable. Expanding the transport results
  shows full timestamps and the TCP measurement network.
- The list uses two columns on wide layouts and one on narrow layouts. The
  explanation of how checks work is available in an inline disclosure.

## Verification checklist

- [ ] Every server appears once, including healthy TCP, fully verified UDP,
  mixed transport, workload-only, and unknown states.
- [ ] The English and Russian layouts fit narrow screens, long server names
  and IPv6 addresses. Row links follow reading order.
- [ ] Counts, priority order, detail links and the empty state pass admin tests.
