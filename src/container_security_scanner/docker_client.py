from __future__ import annotations

import json
import shutil
import subprocess
from typing import Any

import docker
from docker.errors import DockerException

from .models import ContainerInfo


def _normalize_ports(port_settings: dict[str, Any] | None) -> list[str]:
    if not port_settings:
        return []

    normalized: list[str] = []
    for container_port, mappings in port_settings.items():
        if not mappings:
            normalized.append(container_port)
            continue
        for mapping in mappings:
            host_ip = mapping.get("HostIp", "0.0.0.0")
            host_port = mapping.get("HostPort", "")
            normalized.append(f"{host_ip}:{host_port}->{container_port}")
    return normalized


class DockerDiscovery:
    def __init__(self) -> None:
        self._client = None

    def _get_client(self) -> docker.DockerClient:
        if self._client is None:
            self._client = docker.from_env()
        return self._client

    def _list_running_containers_cli(self) -> tuple[list[ContainerInfo], list[str]]:
        if shutil.which("docker") is None:
            return [], ["Docker CLI not found."]

        try:
            completed = subprocess.run(
                ["docker", "ps", "--format", "{{json .}}"],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            return [], ["Docker CLI command timed out while listing containers."]

        if completed.returncode != 0:
            error_text = completed.stderr.strip() or completed.stdout.strip() or "unknown error"
            return [], [f"Docker CLI fallback failed: {error_text}"]

        discovered: list[ContainerInfo] = []
        for line in completed.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue

            ports = [port.strip() for port in payload.get("Ports", "").split(",") if port.strip()]
            discovered.append(
                ContainerInfo(
                    container_id=payload.get("ID", ""),
                    name=payload.get("Names", ""),
                    image=payload.get("Image", ""),
                    status=payload.get("Status", ""),
                    state="running" if payload.get("State", "").lower() == "running" else payload.get("State", ""),
                    command=payload.get("Command"),
                    ports=ports,
                    running_as_root=None,
                    privileged=None,
                )
            )

        notes: list[str] = []
        if discovered:
            notes.append("Container discovery used Docker CLI fallback because Docker SDK access failed.")
        else:
            notes.append("No running containers detected.")
        return discovered, notes

    def list_running_containers(self) -> tuple[list[ContainerInfo], list[str]]:
        try:
            containers = self._get_client().containers.list()
        except DockerException as exc:
            cli_containers, cli_notes = self._list_running_containers_cli()
            if cli_containers:
                cli_notes.insert(0, f"Docker SDK access failed: {exc}")
                return cli_containers, cli_notes
            failure_notes = [f"Unable to connect to Docker daemon with Docker SDK: {exc}"]
            failure_notes.extend(cli_notes)
            return [], failure_notes

        discovered: list[ContainerInfo] = []
        notes: list[str] = []

        for container in containers:
            attrs = container.attrs
            host_config = attrs.get("HostConfig", {})
            config = attrs.get("Config", {})
            state = attrs.get("State", {})
            discovered.append(
                ContainerInfo(
                    container_id=container.short_id,
                    name=container.name,
                    image=container.image.tags[0] if container.image.tags else container.image.id,
                    status=container.status,
                    state=state.get("Status", container.status),
                    command=config.get("Cmd", [""])[0] if config.get("Cmd") else None,
                    created=attrs.get("Created"),
                    ports=_normalize_ports(attrs.get("NetworkSettings", {}).get("Ports")),
                    running_as_root=(config.get("User") in ("", None, "0", "root")),
                    privileged=bool(host_config.get("Privileged", False)),
                )
            )

        if not discovered:
            notes.append("No running containers detected.")

        return discovered, notes
