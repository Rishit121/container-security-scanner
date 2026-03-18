from __future__ import annotations

import json
import shutil
import subprocess

from .models import RuntimeEvent


class FalcoMonitor:
    def __init__(self, executable: str = "falco", timeout_seconds: int = 10) -> None:
        self.executable = executable
        self.timeout_seconds = timeout_seconds

    def available(self) -> bool:
        return shutil.which(self.executable) is not None

    def collect_events(self) -> tuple[list[RuntimeEvent], list[str]]:
        if not self.available():
            return [], ["Falco executable not found. Install Falco to enable runtime event monitoring."]

        command = [
            self.executable,
            "--list",
            "rules",
        ]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=False,
                timeout=self.timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            return [], ["Falco command timed out while probing runtime monitoring state."]

        if completed.returncode != 0:
            error_text = completed.stderr.strip() or completed.stdout.strip() or "unknown error"
            return [], [f"Falco check failed: {error_text}"]

        lines = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
        events = [
            RuntimeEvent(
                source="falco",
                severity="Info",
                message="Falco is installed and rule metadata was retrieved successfully.",
                rule=lines[0] if lines else None,
            )
        ]
        return events, []


class RuntimeEventMapper:
    def filter_events_for_container(self, container_name: str, events: list[RuntimeEvent]) -> list[RuntimeEvent]:
        matched: list[RuntimeEvent] = []
        lowered_name = container_name.lower()
        for event in events:
            message = event.message.lower()
            rule = (event.rule or "").lower()
            if lowered_name in message or lowered_name in rule:
                matched.append(event)
        return matched
