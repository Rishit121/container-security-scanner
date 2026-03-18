from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class ContainerInfo:
    container_id: str
    name: str
    image: str
    status: str
    state: str
    command: str | None = None
    created: str | None = None
    ports: list[str] = field(default_factory=list)
    running_as_root: bool | None = None
    privileged: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class VulnerabilityFinding:
    vulnerability_id: str
    package_name: str
    installed_version: str | None
    fixed_version: str | None
    severity: str
    title: str | None = None
    primary_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class MisconfigurationFinding:
    severity: str
    title: str
    description: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class RuntimeEvent:
    source: str
    severity: str
    message: str
    timestamp: str | None = None
    rule: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ContainerScanResult:
    container: ContainerInfo
    vulnerabilities: list[VulnerabilityFinding] = field(default_factory=list)
    misconfigurations: list[MisconfigurationFinding] = field(default_factory=list)
    runtime_events: list[RuntimeEvent] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "container": self.container.to_dict(),
            "vulnerabilities": [item.to_dict() for item in self.vulnerabilities],
            "misconfigurations": [item.to_dict() for item in self.misconfigurations],
            "runtime_events": [item.to_dict() for item in self.runtime_events],
            "notes": self.notes,
        }


@dataclass(slots=True)
class ScanSummary:
    total_containers: int
    vulnerability_counts: dict[str, int]
    misconfiguration_counts: dict[str, int]
    runtime_event_counts: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ScanReport:
    generated_at: str
    host: str
    results: list[ContainerScanResult]
    summary: ScanSummary
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "host": self.host,
            "results": [result.to_dict() for result in self.results],
            "summary": self.summary.to_dict(),
            "notes": self.notes,
        }
