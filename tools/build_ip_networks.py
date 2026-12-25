"""
Build the offline address-to-network table REMN ships (backend/services/reference/ip_networks.xz).

    python tools/build_ip_networks.py OUT --v4 iptoasn-asn-ipv4.csv --v6 iptoasn-asn-ipv6.csv --date 2026-06-17
    python tools/build_ip_networks.py OUT --tsv ip2asn-combined.tsv.gz --date 2026-12-25

The data is IPtoASN's (https://iptoasn.com), in the public domain under the Open Data Commons
Public Domain Dedication and License 1.0. --tsv reads the file that site publishes
(start, end, AS number, country, AS name); --v4 and --v6 read the same data as the npm package
@ip-location-db/iptoasn-asn carries it (start, end, AS number, AS name).

The file is one xz stream: a line of JSON (what the table is, and how many rows each part has),
then little-endian columns: the IPv4 range starts (each as its distance from the one before), the
IPv4 owners, the IPv6 starts (first 64 bits, the same way), the IPv6 owners, the AS numbers, and
the AS names, one a line. A range runs to the next start; owner 0 is "announced by nobody".
"""

from __future__ import annotations

import argparse
import csv
import gzip
import io
import ipaddress
import json
import lzma
import sys
from array import array
from collections.abc import Iterable, Iterator

NAME_CHARS = 64
Range = tuple[int, int, int, str]


def read_csv(path: str) -> Iterator[Range]:
    with open(path, encoding="utf-8", newline="") as fh:
        for start, end, asn, name in csv.reader(fh):
            yield int(ipaddress.ip_address(start)), int(ipaddress.ip_address(end)), int(asn), name


def read_tsv(path: str) -> Iterator[tuple[int, Range]]:
    """(address family, range) of each announced row of IPtoASN's own file."""
    with gzip.open(path, "rb") as raw:
        for line in io.TextIOWrapper(raw, encoding="utf-8"):
            start, end, asn, _country, name = line.rstrip("\n").split("\t", 4)
            if asn != "0":
                first = ipaddress.ip_address(start)
                yield first.version, (int(first), int(ipaddress.ip_address(end)), int(asn), name)


def columns(ranges: Iterable[Range], shift: int, index: dict[int, int], names: list[tuple[int, str]]) -> tuple[list[int], list[int]]:
    """Range starts and owners, with a row of owner 0 for each gap and neighbours of one owner joined."""
    starts: list[int] = []
    owners: list[int] = []

    def put(start: int, owner: int) -> None:
        if starts and starts[-1] == start:
            owners[-1] = owner
        elif not owners or owners[-1] != owner:
            starts.append(start)
            owners.append(owner)

    after = -1
    for start, end, asn, name in sorted(ranges):
        first, last = start >> shift, end >> shift
        if asn not in index:
            index[asn] = len(names) + 1
            names.append((asn, " ".join(name.split())[:NAME_CHARS]))
        if first > after and after >= 0:
            put(after, 0)
        put(max(first, after), index[asn])
        after = max(after, last + 1)
    if after >= 0 and after < 1 << (32 if shift == 0 else 64):
        put(after, 0)
    return starts, owners


def packed(code: str, values: Iterable[int]) -> bytes:
    out = array(code, values)
    if sys.byteorder == "big":
        out.byteswap()
    return out.tobytes()


def steps(starts: list[int]) -> Iterator[int]:
    before = 0
    for s in starts:
        yield s - before
        before = s


def build(v4: Iterable[Range], v6: Iterable[Range], date: str) -> bytes:
    index: dict[int, int] = {}
    names: list[tuple[int, str]] = []
    starts4, owners4 = columns(v4, 0, index, names)
    starts6, owners6 = columns(v6, 64, index, names)
    head = {
        "table": "IPtoASN",
        "source": "https://iptoasn.com",
        "licence": "PDDL-1.0",
        "date": date,
        "v4": len(starts4),
        "v6": len(starts6),
        "networks": len(names),
    }
    body = b"".join(
        (
            json.dumps(head, sort_keys=True).encode() + b"\n",
            packed("I", steps(starts4)),
            packed("I", owners4),
            packed("Q", steps(starts6)),
            packed("I", owners6),
            packed("I", (n for n, _ in names)),
            "\n".join(n for _, n in names).encode(),
        )
    )
    filters = [{"id": lzma.FILTER_LZMA2, "preset": 9 | lzma.PRESET_EXTREME, "lc": 0, "lp": 2, "pb": 2}]
    return lzma.compress(body, format=lzma.FORMAT_XZ, filters=filters)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out")
    ap.add_argument("--v4")
    ap.add_argument("--v6")
    ap.add_argument("--tsv")
    ap.add_argument("--date", required=True, help="the day of the data, YYYY-MM-DD")
    args = ap.parse_args()
    if args.tsv:
        rows = list(read_tsv(args.tsv))
        v4, v6 = [r for v, r in rows if v == 4], [r for v, r in rows if v == 6]
    elif args.v4 and args.v6:
        v4, v6 = list(read_csv(args.v4)), list(read_csv(args.v6))
    else:
        ap.error("give --tsv, or --v4 and --v6")
    data = build(v4, v6, args.date)
    with open(args.out, "wb") as fh:
        fh.write(data)
    print(f"{args.out}: {len(data):,} bytes, {len(v4):,} IPv4 and {len(v6):,} IPv6 ranges, of {args.date}")


if __name__ == "__main__":
    main()
