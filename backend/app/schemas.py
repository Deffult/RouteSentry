# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

"""Request validation."""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr

from .topology import (
    DEFAULT,
    MAX_ASNS,
    MAX_PREFIXES,
    MAX_ROAS,
    Topology,
    build_topology,
)

MAX_LINKS = MAX_ASNS * (MAX_ASNS - 1) // 2


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RoaIn(_Strict):
    prefix: StrictStr = Field(max_length=64)
    origin: StrictInt
    max_length: StrictInt


class TopologyIn(_Strict):
    asns: list[StrictInt] = Field(max_length=MAX_ASNS)
    p2c: list[tuple[StrictInt, StrictInt]] = Field(max_length=MAX_LINKS)
    peers: list[tuple[StrictInt, StrictInt]] = Field(max_length=MAX_LINKS)
    origins: dict[str, StrictInt] = Field(max_length=MAX_PREFIXES)
    roas: list[RoaIn] = Field(max_length=MAX_ROAS)

    def build(self) -> Topology:
        return build_topology(self.asns, self.p2c, self.peers, self.origins,
                              [(r.prefix, r.origin, r.max_length) for r in self.roas])


class ScenarioIn(_Strict):
    anomaly: StrictStr = "origin_hijack"
    attacker: StrictInt = 64520
    victim_prefix: StrictStr = "192.0.2.0/24"
    topology: TopologyIn | None = None

    def build_topology(self) -> Topology:
        return self.topology.build() if self.topology else DEFAULT


class RunIn(ScenarioIn):
    defenses: dict[str, list[StrictInt]] = Field(default_factory=dict, max_length=3)
