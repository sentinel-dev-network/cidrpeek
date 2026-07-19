"""cidrpeek — explain a CIDR block: network, broadcast, host range, counts, membership.

Stdlib-only (ipaddress). Supports IPv4 and IPv6.

Library API:
    peek(cidr, strict=False) -> dict   full explanation of a CIDR
    contains(cidr, ip) -> bool         is ip inside cidr?
    overlaps(cidr_a, cidr_b) -> bool   do two CIDRs share any addresses?

Conventions:
- Non-strict by default: "10.0.0.5/24" is accepted and resolved to its
  containing network 10.0.0.0/24 (reported via host_bits_set/given_address).
- IPv4 /31 follows RFC 3021 (2 usable point-to-point hosts); /32 is 1 host.
- IPv6 has no broadcast; all addresses in the block are counted usable.
"""
from __future__ import annotations

import ipaddress
from typing import Optional, Union

__version__ = "0.1.0"
__all__ = ["peek", "contains", "overlaps", "CidrError", "__version__"]

_Net = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


class CidrError(ValueError):
    """Raised for invalid CIDR or IP input."""


def _parse_network(cidr: str, strict: bool = False) -> _Net:
    text = (cidr or "").strip()
    if not text:
        raise CidrError("empty CIDR")
    try:
        return ipaddress.ip_network(text, strict=strict)
    except ValueError as exc:
        raise CidrError(str(exc)) from None


def _flag(net: _Net, name: str) -> bool:
    """Read a classification flag off the network, falling back to its
    network address (some Python versions lack e.g. is_global on networks)."""
    try:
        val = getattr(net, name, None)
    except (NotImplementedError, ValueError):
        val = None
    if val is None:
        try:
            val = getattr(net.network_address, name, False)
        except (NotImplementedError, ValueError):
            val = False
    return bool(val)


def contains(cidr: str, ip: str) -> bool:
    """True if ip is inside cidr. Version mismatch (v4 vs v6) is False."""
    net = _parse_network(cidr, strict=False)
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError as exc:
        raise CidrError(str(exc)) from None
    if addr.version != net.version:
        return False
    return addr in net


def overlaps(cidr_a: str, cidr_b: str) -> bool:
    """True if the two CIDRs share any addresses. Version mismatch is False."""
    a = _parse_network(cidr_a, strict=False)
    b = _parse_network(cidr_b, strict=False)
    if a.version != b.version:
        return False
    return a.overlaps(b)


def peek(cidr: str, strict: bool = False) -> dict:
    """Explain a CIDR. Returns a dict of facts about the block.

    Raises CidrError on invalid input, or (with strict=True) when the
    address part has host bits set below the prefix.
    """
    net = _parse_network(cidr, strict=strict)
    total = net.num_addresses
    prefix = net.prefixlen

    if net.version == 4:
        broadcast: Optional[str] = str(net.broadcast_address)
        if prefix >= 31:  # /31 RFC 3021 pair, /32 single host
            first, last = str(net.network_address), str(net.broadcast_address)
            usable = total
        else:
            first = str(net.network_address + 1)
            last = str(net.broadcast_address - 1)
            usable = total - 2
    else:
        broadcast = None  # IPv6 has no broadcast address
        first = str(net.network_address)
        last = str(net[-1])
        usable = total

    given_ip = None
    addr_part = (cidr or "").strip().split("/", 1)[0].strip()
    try:
        given_ip = ipaddress.ip_address(addr_part)
    except ValueError:
        pass  # e.g. integer forms; network parsing already succeeded
    host_bits_set = given_ip is not None and given_ip != net.network_address

    return {
        "input": (cidr or "").strip(),
        "version": net.version,
        "network": str(net),
        "network_address": str(net.network_address),
        "prefixlen": prefix,
        "netmask": str(net.netmask),
        "hostmask": str(net.hostmask),
        "broadcast_address": broadcast,
        "first_host": first,
        "last_host": last,
        "total_addresses": total,
        "usable_hosts": usable,
        "host_bits_set": host_bits_set,
        "given_address": str(given_ip) if given_ip is not None else None,
        "is_private": _flag(net, "is_private"),
        "is_global": _flag(net, "is_global"),
        "is_loopback": _flag(net, "is_loopback"),
        "is_link_local": _flag(net, "is_link_local"),
        "is_multicast": _flag(net, "is_multicast"),
        "is_reserved": _flag(net, "is_reserved"),
    }
