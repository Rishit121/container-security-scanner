from __future__ import annotations

from .models import ContainerInfo, MisconfigurationFinding


class MisconfigurationAnalyzer:
    def analyze(self, container: ContainerInfo) -> list[MisconfigurationFinding]:
        findings: list[MisconfigurationFinding] = []

        if container.running_as_root:
            findings.append(
                MisconfigurationFinding(
                    severity="High",
                    title="Container Running As Root",
                    description="The container appears to run with the root user inside the container namespace.",
                    recommendation="Set a non-root USER in the image or container runtime configuration.",
                )
            )

        if container.privileged:
            findings.append(
                MisconfigurationFinding(
                    severity="Critical",
                    title="Privileged Container",
                    description="The container is running with the privileged flag enabled.",
                    recommendation="Disable privileged mode and grant only the specific capabilities required.",
                )
            )

        if container.ports:
            findings.append(
                MisconfigurationFinding(
                    severity="Medium",
                    title="Exposed Container Ports",
                    description=f"The container exposes ports: {', '.join(container.ports)}.",
                    recommendation="Confirm that each exposed port is necessary and restricted with network policy or firewall rules.",
                )
            )

        if container.status != "running":
            findings.append(
                MisconfigurationFinding(
                    severity="Low",
                    title="Container Not Fully Running",
                    description=f"The container state is reported as {container.status}.",
                    recommendation="Validate whether the container is healthy and expected to be in this state.",
                )
            )

        return findings
