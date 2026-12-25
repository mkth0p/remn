"""
Which network an address belongs to, and what kind of network it is, without asking anyone.

``ip_networks.xz`` is IPtoASN's table of announced address ranges (https://iptoasn.com, in the
public domain under the PDDL 1.0), packed by tools/build_ip_networks.py. It says who announced an
address on the day the table was made: an address that has changed hands since reads as its
former owner, and one nobody announced that day has none. IPv6 is held to the /64.

The kind of a network is REMN's own reading of its owner. Most come from the short lists below;
beyond them a name that says hosting ("... VPS", "... Datacenter") is taken at its word, and
``basis`` tells the two apart. A network in none of them is an access network or an organisation's
own ("other"): that is an absence of knowledge, not a clean bill.
"""

from __future__ import annotations

import functools
import ipaddress
import json
import lzma
import re
import sys
from array import array
from bisect import bisect_right
from dataclasses import dataclass
from itertools import accumulate
from pathlib import Path

_FILE = Path(__file__).resolve().parent / "ip_networks.xz"

HOSTING, VPN, GATEWAY, MICROSOFT, OTHER, PRIVATE, UNKNOWN = "hosting", "vpn", "gateway", "microsoft", "other", "private", "unknown"
KIND_LABEL = {
    HOSTING: "hosting provider",
    VPN: "VPN or anonymity network",
    GATEWAY: "web gateway or relay",
    MICROSOFT: "Microsoft",
    OTHER: "access network or organisation",
    PRIVATE: "private address",
    UNKNOWN: "no known owner",
}

# networks that rent servers to anyone
_HOSTING = frozenset(
    int(n)
    for n in (
        # the large clouds
        "16509 14618 8987 396982 15169 31898 14061 24940 213230 212317 16276 35540 63949 20473 45102 37963 134963 132203 45090 136907 "
        # server and VPS providers
        "9009 60068 212238 51167 40021 197540 12876 29802 53667 62240 60781 28753 30633 7203 396362 395954 59253 49981 43350 51396 44477 "
        "200651 210558 215540 54825 22612 46606 26496 8560 64236 62904 397373 23470 55081 11878 36352 55286 40676 25820 32097 19318 47583 "
        "46844 63023 30058 18779 203020 44559 54290 29066 24961 8972 34119 20860 42831 21409 50673 206264 209588 211252 202425 49505 48282 "
        "197695 198610 49392 9123 207713 216071 58061 199524 60404 57043 201814 56630 49870 399629 21859 13213 25369 51852 61317 3223 34665 "
        "206092 137409 207990 214677 62217 136557 133499 200019 63473 214036"
    ).split()
)
# VPN services with networks of their own, and Tor
_VPN = frozenset({39351, 216025, 209103, 199218, 62371, 203619, 136787, 147049, 141039, 60729, 214879, 397282})
# where an organisation's own traffic, or a phone's, comes out on its way to Microsoft: secure web
# gateways, and the relays behind Cloudflare WARP and iCloud Private Relay
_GATEWAY = frozenset({22616, 62044, 53813, 53444, 62907, 55256, 54538, 396421, 394089, 44444, 42465, 36692, 62654, 396253, 13335, 54113, 36183, 20940})
_MICROSOFT = frozenset({8075, 8068, 8069, 8070, 12076, 3598})
_HOSTING_NAME = re.compile(
    r"(?i)(?:\bhosting\b|hosting(?:\b|-)|\bvps\b|\bvds\b|data ?-?cent(?:er|re)|\bcolo(?:cation)?\b|dedicated servers?|\bservers?\b|\bcloud (?:hosting|computing)\b)"
)


@dataclass(frozen=True, slots=True)
class Network:
    """The owner of an address. asn 0 is none known; basis says what the kind rests on."""

    asn: int
    name: str
    kind: str
    basis: str = ""

    @property
    def label(self) -> str:
        if not self.asn:
            return KIND_LABEL[self.kind]
        return f"AS{self.asn} {self.name}".strip()

    def to_dict(self) -> dict[str, object]:
        return {"asn": self.asn or None, "name": self.name, "kind": self.kind, "basis": self.basis, "label": self.label}


class _Table:
    def __init__(self, raw: bytes) -> None:
        head, _, body = raw.partition(b"\n")
        self.info: dict[str, object] = json.loads(head)
        at = 0

        def column(code: str, n: int) -> array[int]:
            nonlocal at
            out = array(code)
            size = n * out.itemsize
            out.frombytes(body[at : at + size])
            if sys.byteorder == "big":
                out.byteswap()
            at += size
            return out

        n4, n6, networks = (int(self.info[k]) for k in ("v4", "v6", "networks"))  # type: ignore[call-overload]
        self.starts4 = array("I", accumulate(column("I", n4)))
        self.owners4 = column("I", n4)
        self.starts6 = array("Q", accumulate(column("Q", n6)))
        self.owners6 = column("I", n6)
        self.asns = column("I", networks)
        self.names = body[at:].decode("utf-8").split("\n")
        self.name_of = dict(zip(self.asns, self.names))

    def asn(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> int:
        starts, owners, value = (self.starts4, self.owners4, int(ip)) if ip.version == 4 else (self.starts6, self.owners6, int(ip) >> 64)
        i = bisect_right(starts, value) - 1
        owner = owners[i] if i >= 0 else 0
        return self.asns[owner - 1] if owner else 0


@functools.cache
def _table() -> _Table | None:
    try:
        return _Table(lzma.decompress(_FILE.read_bytes()))
    except OSError:
        return None


def table_info() -> dict[str, object]:
    """What the table is: its source, licence and date. Empty when the file is not installed."""
    t = _table()
    return dict(t.info) if t else {}


def network_kind(asn: int, name: str) -> tuple[str, str]:
    """(kind, what it rests on) of a network by its number and its owner's name."""
    for numbers, kind in ((_MICROSOFT, MICROSOFT), (_VPN, VPN), (_GATEWAY, GATEWAY), (_HOSTING, HOSTING)):
        if asn in numbers:
            return kind, "listed"
    if _HOSTING_NAME.search(name):
        return HOSTING, "its name"
    return (OTHER, "") if asn else (UNKNOWN, "")


@functools.lru_cache(maxsize=65_536)
def network_of(ip: str | None, asn: int | None = None) -> Network:
    """The network of an address. ``asn`` is the one the record itself states (Entra writes
    autonomousSystemNumber beside the address): it was true at the time, so it goes before the table."""
    try:
        addr = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return Network(0, "", UNKNOWN)
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    t = _table()
    if not asn:
        # the table goes first: it holds what is announced, and documentation ranges are "private" to ipaddress
        asn = t.asn(addr) if t else 0
        if not asn and not addr.is_global:
            return Network(0, "", PRIVATE)
    name = t.name_of.get(asn, "") if t else ""
    kind, basis = network_kind(asn, name)
    return Network(asn, name, kind, basis)
