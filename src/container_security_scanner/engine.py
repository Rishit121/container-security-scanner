from __future__ import annotations

import socket
from datetime import datetime, timezone

from .docker_client import DockerDiscovery
from .misconfiguration import MisconfigurationAnalyzer
from .models import ContainerScanResult, ScanReport
from .reporting import build_summary
from .runtime_monitor import FalcoMonitor, RuntimeEventMapper
from .vulnerability_scanner import TrivyScanner


class ScannerEngine:
    def __init__(
        self,
        docker_discovery: DockerDiscovery | None = None,
        vulnerability_scanner: TrivyScanner | None = None,
        misconfiguration_analyzer: MisconfigurationAnalyzer | None = None,
        falco_monitor: FalcoMonitor | None = None,
    ) -> None:
        self.docker_discovery = docker_discovery or DockerDiscovery()
        self.vulnerability_scanner = vulnerability_scanner or TrivyScanner()
        self.misconfiguration_analyzer = misconfiguration_analyzer or MisconfigurationAnalyzer()
        self.falco_monitor = falco_monitor or FalcoMonitor()
        self.runtime_event_mapper = RuntimeEventMapper()

    def scan(self) -> ScanReport:
        containers, discovery_notes = self.docker_discovery.list_running_containers()
        runtime_events, runtime_notes = self.falco_monitor.collect_events()
        report_notes = []
        report_notes.extend(discovery_notes)
        report_notes.extend(runtime_notes)

        results: list[ContainerScanResult] = []
        for container in containers:
            vulnerabilities, trivy_notes = self.vulnerability_scanner.scan_image(container.image)
            misconfigurations = self.misconfiguration_analyzer.analyze(container)
            matched_events = self.runtime_event_mapper.filter_events_for_container(container.name, runtime_events)

            notes = []
            notes.extend(trivy_notes)
            notes.extend(runtime_notes)
            results.append(
                ContainerScanResult(
                    container=container,
                    vulnerabilities=vulnerabilities,
                    misconfigurations=misconfigurations,
                    runtime_events=matched_events,
                    notes=notes,
                )
            )

        if not results and discovery_notes:
            # Preserve an empty report with a synthetic note-less scan result list.
            results = []

        report = ScanReport(
            generated_at=datetime.now(timezone.utc).isoformat(),
            host=socket.gethostname(),
            results=results,
            summary=build_summary(results),
            notes=report_notes,
        )

        return report
