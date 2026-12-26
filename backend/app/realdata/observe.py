"""Turn archived BGP updates into the observations the detector consumes.

Real archives give one record per (prefix, collector peer). The detector's event
shape expects the path as received, with the neighbour first and the claimed
origin last, which is exactly what a BGP4MP record holds.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from .mrt import Record, records


def collapse(path: Iterable[int]) -> tuple[int, ...]:
    """Drop AS prepends; they carry no routing meaning for these signals."""
    out: list[int] = []
    for asn in path:
        if not out or out[-1] != asn:
            out.append(asn)
    return tuple(out)


@dataclass(frozen=True)
class Observation:
    ts: int
    observer: int
    prefix: str
    path: tuple[int, ...]

    @property
    def origin(self) -> int:
        return self.path[-1]


def stream(paths: list[str], since: int, until: int) -> Iterator[Observation]:
    """Announcements inside [since, until]; withdrawals are skipped."""
    for path in paths:
        for rec in records(path):
            if rec.withdrawn or not rec.path or not (since <= rec.ts <= until):
                continue
            yield Observation(rec.ts, rec.peer_as, rec.prefix, collapse(rec.path))


def events(paths: list[str], since: int, until: int, unique: bool = True) -> Iterator[dict]:
    """Detector events for a window, in the shape `detector.detect` expects.

    With `unique`, the same (prefix, path) announced by many peers is judged once:
    a collector with 60 peers would otherwise multiply the work by 60 without
    adding a distinct routing claim.
    """
    seen: set[tuple[str, tuple[int, ...]]] = set()
    for obs in stream(paths, since, until):
        if unique:
            key = (obs.prefix, obs.path)
            if key in seen:
                continue
            seen.add(key)
        yield {"ts": obs.ts, "tick": obs.ts, "asn": obs.observer, "prefix": obs.prefix,
               "path": list(obs.path), "origin": obs.origin, "learned": None}
