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


# -- response models for the product pages -----------------------------------
class RoaOut(BaseModel):
    prefix: str
    origin: int
    max_length: int


class PrefixOut(BaseModel):
    prefix: str
    in_lab: bool
    origin: int | None
    origin_as_name: str | None
    covered_by: str | None
    covered_by_origin: int | None
    more_specific_of_lab_prefix: bool
    roas: list[RoaOut]
    authorised_origins: list[int]
    rov_state: str
    max_length: int | None
    would_accept_outsider: str | None
    same_origin_state: str | None = None
    hijack_visibility: str


class AsOut(BaseModel):
    asn: int
    providers: list[int]
    customers: list[int]
    peers: list[int]
    degree: int
    role: str
    originates: list[str]
    reaches: int
    prefixes_in_lab: int
    cannot_reach: list[str]


class TimelineStep(BaseModel):
    tick: int
    changed_asns: list[int]
    counts: dict[str, int]
    harmed: int


class TimelineIncident(BaseModel):
    kind: str
    suspect_asn: int
    first_tick: int | None = None
    risk_score: int


class TimelineOut(BaseModel):
    run_id: int | None = None
    anomaly: str
    attacker: int
    victim_prefix: str
    steps: list[TimelineStep]
    incidents: list[TimelineIncident]
    converged: bool


class BenchmarkRow(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    id: str
    title: str
    source: str
    detected: bool
    attributed: bool
    incident_class: str | None = Field(alias="class", default=None)
    first_alarm: str | None = None
    watchlist_size: int
    announcements: int
    incident_count: int
    control_incident_count: int
    control_alarms_on_watchlist: int
    rank_by_blast: int | None = None
    rank_by_risk: int | None = None


class BenchmarkOut(BaseModel):
    generated_at: str | None = None
    method: str | None = None
    sources: list[str]
    ranking_rule: str
    rows: list[BenchmarkRow]
