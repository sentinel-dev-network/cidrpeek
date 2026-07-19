"""Command-line interface for cidrpeek."""
from __future__ import annotations

import argparse
import json
import sys

from . import CidrError, __version__, contains, overlaps, peek

_FLAG_KEYS = (
    "is_private",
    "is_global",
    "is_loopback",
    "is_link_local",
    "is_multicast",
    "is_reserved",
)


def _fmt_int(n: int) -> str:
    return f"{n:,}"


def _flags_line(info: dict) -> str:
    names = [k[3:].replace("_", "-") for k in _FLAG_KEYS if info[k]]
    return ", ".join(names) if names else "none"


def _human(info: dict) -> str:
    lines = [
        f"CIDR:       {info['network']} (IPv{info['version']})",
        f"Network:    {info['network_address']}",
        f"Netmask:    {info['netmask']}  (/{info['prefixlen']})",
        f"Wildcard:   {info['hostmask']}",
    ]
    if info["broadcast_address"] is not None:
        lines.append(f"Broadcast:  {info['broadcast_address']}")
    else:
        lines.append("Broadcast:  n/a (IPv6 has no broadcast)")
    lines.append(f"Hosts:      {info['first_host']} - {info['last_host']}")
    lines.append(
        f"Usable:     {_fmt_int(info['usable_hosts'])} of "
        f"{_fmt_int(info['total_addresses'])} addresses"
    )
    lines.append(f"Flags:      {_flags_line(info)}")
    if info["host_bits_set"]:
        lines.append(
            f"Note:       input address {info['given_address']} has host bits set; "
            f"the containing network is {info['network']}"
        )
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="cidrpeek",
        description=(
            "Explain a CIDR block: network, broadcast, host range, "
            "counts, and contains/overlaps checks."
        ),
    )
    parser.add_argument(
        "cidr", help="CIDR block or bare IP, e.g. 10.0.0.0/24 or 2001:db8::/64"
    )
    parser.add_argument(
        "--contains", metavar="IP",
        help="check whether IP is inside CIDR (exit 0 yes, 1 no)",
    )
    parser.add_argument(
        "--overlaps", metavar="CIDR2",
        help="check whether CIDR overlaps CIDR2 (exit 0 yes, 1 no)",
    )
    parser.add_argument(
        "--json", action="store_true", help="emit JSON instead of human text"
    )
    parser.add_argument(
        "--strict", action="store_true", help="reject CIDRs with host bits set"
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    args = parser.parse_args(argv)

    try:
        info = peek(args.cidr, strict=args.strict)
        rc = 0
        if args.contains is not None:
            hit = contains(args.cidr, args.contains)
            info["contains"] = {"ip": args.contains.strip(), "result": hit}
            if not hit:
                rc = 1
        if args.overlaps is not None:
            hit = overlaps(args.cidr, args.overlaps)
            info["overlaps"] = {"cidr": args.overlaps.strip(), "result": hit}
            if not hit:
                rc = 1
    except CidrError as exc:
        print(f"cidrpeek: error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(info, indent=2))
    else:
        out = [_human(info)]
        if "contains" in info:
            out.append(
                f"Contains {info['contains']['ip']}:  "
                + ("yes" if info["contains"]["result"] else "no")
            )
        if "overlaps" in info:
            out.append(
                f"Overlaps {info['overlaps']['cidr']}:  "
                + ("yes" if info["overlaps"]["result"] else "no")
            )
        print("\n".join(out))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
