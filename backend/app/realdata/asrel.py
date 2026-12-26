"""AS relationships from CAIDA's public AS-relationship datasets.

CAIDA publishes one line per link: `provider|customer|-1` for a
provider-customer link and `a|b|0` for a peering link. The whole Internet is
about 1.2 million links, so they are packed into one int-keyed dict rather than
a dict of dicts.
"""
from __future__ import annotations

import bz2
import gzip
from collections.abc import Iterator

PROVIDER = "provider"
CUSTOMER = "customer"
PEER = "peer"


class Neighbours:
    """One AS's neighbours, in the shape the detector expects from a rel map."""

    __slots__ = ("_index", "_asn")

    def __init__(self, index: "RelIndex", asn: int):
        self._index = index
        self._asn = asn

    def __contains__(self, other: object) -> bool:
        return isinstance(other, int) and self._index.relation(self._asn, other) is not None

    def get(self, other: int, default=None):
        found = self._index.relation(self._asn, other)
        return default if found is None else found

    def __iter__(self) -> Iterator[int]:
        raise TypeError("iterate the index, not one AS's neighbours")

    def __len__(self) -> int:
        return self._index.degree(self._asn)


class RelIndex:
    """What each AS is to each of its neighbours, keyed by a packed pair."""

    def __init__(self, links: dict[int, str]):
        self._links = links
        self._degree: dict[int, int] = {}
        for key in links:
            a, b = key >> 32, key & 0xFFFFFFFF
            self._degree[a] = self._degree.get(a, 0) + 1
            self._degree[b] = self._degree.get(b, 0) + 1

    @staticmethod
    def key(a: int, b: int) -> int:
        return (a << 32) | b

    def relation(self, a: int, b: int) -> str | None:
        return self._links.get(self.key(a, b))

    def degree(self, asn: int) -> int:
        return self._degree.get(asn, 0)

    def known(self, asn: int) -> bool:
        """True when the dataset says anything at all about this AS."""
        return asn in self._degree

    def get(self, asn: int, default=None) -> Neighbours:
        return Neighbours(self, asn)

    def __len__(self) -> int:
        return len(self._links)

    @classmethod
    def load(cls, path: str) -> "RelIndex":
        opener = bz2.open if path.endswith(".bz2") else gzip.open if path.endswith(".gz") else open
        links: dict[int, str] = {}
        with opener(path, "rt") as fh:
            for line in fh:
                if not line or line[0] in "#\n":
                    continue
                parts = line.strip().split("|")
                if len(parts) < 3:  # serial-2 files add a source column
                    continue
                try:
                    a, b, rel = int(parts[0]), int(parts[1]), int(parts[2])
                except ValueError:
                    continue
                if rel == -1:
                    links[cls.key(a, b)] = CUSTOMER   # b is a's customer
                    links[cls.key(b, a)] = PROVIDER
                elif rel == 0:
                    links[cls.key(a, b)] = PEER
                    links[cls.key(b, a)] = PEER
        return cls(links)
