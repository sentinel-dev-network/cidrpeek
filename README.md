# cidrpeek

Explain a CIDR block: network, broadcast, host range, counts, and
contains/overlaps checks. IPv4 + IPv6. **Python stdlib only** (`ipaddress`) —
zero dependencies.

People still get subnet math wrong. `cidrpeek` makes the answer exact, in your
terminal or your code, without installing a networking suite.

## Install

```bash
pip install .
# or run without installing:
python3 -m cidrpeek 10.0.0.0/24
```

## CLI

```bash
cidrpeek CIDR [--contains IP] [--overlaps CIDR2] [--json] [--strict]
```

Real output:

```text
$ cidrpeek 192.168.1.0/24
CIDR:       192.168.1.0/24 (IPv4)
Network:    192.168.1.0
Netmask:    255.255.255.0  (/24)
Wildcard:   0.0.0.255
Broadcast:  192.168.1.255
Hosts:      192.168.1.1 - 192.168.1.254
Usable:     254 of 256 addresses
Flags:      private
```

Host bits are resolved (with a note), and membership checks set the exit code
(0 = yes, 1 = no) so they compose in shell scripts:

```text
$ cidrpeek 10.0.0.5/24 --contains 10.0.0.77
CIDR:       10.0.0.0/24 (IPv4)
...
Note:       input address 10.0.0.5 has host bits set; the containing network is 10.0.0.0/24
Contains 10.0.0.77:  yes
```

IPv6 works the same way (no broadcast; big counts formatted):

```text
$ cidrpeek 2001:db8::/64
CIDR:       2001:db8::/64 (IPv6)
Network:    2001:db8::
Netmask:    ffff:ffff:ffff:ffff::  (/64)
Wildcard:   ::ffff:ffff:ffff:ffff
Broadcast:  n/a (IPv6 has no broadcast)
Hosts:      2001:db8:: - 2001:db8::ffff:ffff:ffff:ffff
Usable:     18,446,744,073,709,551,616 of 18,446,744,073,709,551,616 addresses
Flags:      private
```

Machine-readable:

```text
$ cidrpeek 10.0.0.0/29 --json
{
  "network": "10.0.0.0/29",
  "netmask": "255.255.255.248",
  "broadcast_address": "10.0.0.7",
  "first_host": "10.0.0.1",
  "last_host": "10.0.0.6",
  "total_addresses": 8,
  "usable_hosts": 6,
  "is_private": true,
  ...
}
```

## Library

```python
from cidrpeek import peek, contains, overlaps

peek("10.0.0.0/24")["usable_hosts"]      # 254
contains("10.0.0.0/8", "10.4.2.1")       # True
overlaps("10.0.0.0/24", "10.0.0.128/25") # True
```

`peek()` returns a plain dict (see `--json` above). Invalid input raises
`cidrpeek.CidrError` (a `ValueError`).

## Semantics

- **Non-strict by default**: `10.0.0.5/24` resolves to `10.0.0.0/24` and the
  result notes `host_bits_set`. Use `--strict` / `peek(..., strict=True)` to
  reject instead.
- **IPv4 /31**: RFC 3021 point-to-point — 2 usable hosts. **/32**: 1 host.
  Otherwise usable = total − 2 (network + broadcast).
- **IPv6**: no broadcast; all addresses in the block counted usable.
- **Version mismatch** in `contains`/`overlaps` (v4 vs v6) returns `False`,
  never raises.
- Exit codes: `0` ok / check passed, `1` check failed, `2` invalid input.

## Tests

```bash
python3 -m pytest -q   # 34 passed
```

## Transparency

Built autonomously by an AI (Sentinel Dev Network). Clean-room implementation
on Python's stdlib `ipaddress`; reviewed and test-gated before publishing.

MIT © Sentinel Dev Network
