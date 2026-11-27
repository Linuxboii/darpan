"""Threaded DNS resolution and wildcard-DNS detection using only the stdlib resolver."""

from __future__ import annotations

import ipaddress
import secrets
import socket
from concurrent.futures import ThreadPoolExecutor

STATUS_RESOLVED = "resolved"
STATUS_UNRESOLVED = "unresolved"
STATUS_WILDCARD = "wildcard"


def resolve(name: str) -> list[str]:
    """Return the sorted unique addresses for name, or [] if it does not resolve."""
    try:
        infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    addrs = {info[4][0].split("%", 1)[0] for info in infos}
    # IPv4 first, then IPv6, each in numeric order.
    return sorted(addrs, key=_addr_key)


def _addr_key(addr: str):
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return (2, 0, addr)
    return (ip.version, int(ip), addr)


def resolve_many(names, threads: int = 20, resolver=resolve) -> dict[str, list[str]]:
    names = list(names)
    if not names:
        return {}
    with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
        return dict(zip(names, pool.map(resolver, names)))


def probe_wildcards(zones, threads: int = 20, resolver=resolve, probes: int = 2) -> dict[str, set]:
    """For each zone, resolve random labels under it. Zones that answer have wildcard DNS.

    Returns {zone: set_of_wildcard_ips} for zones that do.
    """
    targets = {}
    for zone in zones:
        for _ in range(probes):
            targets[f"sd-{secrets.token_hex(6)}.{zone}"] = zone
    answers = resolve_many(targets, threads, resolver)
    out: dict[str, set] = {}
    for probe, ips in answers.items():
        if ips:
            out.setdefault(targets[probe], set()).update(ips)
    return out


def nearest_wildcard_zone(name: str, wildcard_zones) -> str | None:
    """Find the closest strict ancestor of name that has wildcard DNS."""
    labels = name.split(".")
    for i in range(1, len(labels) - 1):
        parent = ".".join(labels[i:])
        if parent in wildcard_zones:
            return parent
    return None


def classify(name: str, ips, wildcard_map) -> str:
    if not ips:
        return STATUS_UNRESOLVED
    zone = nearest_wildcard_zone(name, wildcard_map)
    if zone is not None and set(ips) <= wildcard_map[zone]:
        return STATUS_WILDCARD
    return STATUS_RESOLVED
