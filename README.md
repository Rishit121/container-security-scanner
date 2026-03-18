# Container Runtime Security Scanner

Container Runtime Security Scanner is a Python-based security project that discovers active Docker containers, inspects them for risky runtime configurations, scans their images for vulnerabilities with Trivy, and surfaces runtime monitoring signals from Falco in a structured report.

## Project Overview

Traditional container security often stops at build time. This project focuses on runtime security so teams can continue identifying risk after containers are deployed and running. The scanner is designed as a modular engine that can be extended into CI/CD integrations, dashboards, or Kubernetes-aware workloads later.

## Objectives

- Detect active Docker containers running on a host
- Identify known vulnerabilities in container images
- Detect unsafe container configurations
- Monitor runtime behavior for suspicious activity
- Generate actionable CLI and JSON reports

## Key Features

### 1. Container Discovery

- Detects running Docker containers through the Docker SDK
- Collects metadata including container ID, name, image, status, state, and ports

### 2. Vulnerability Scanning

- Integrates with Trivy through a subprocess adapter
- Parses CVE findings from JSON output
- Tracks severity levels such as Low, Medium, High, and Critical

### 3. Misconfiguration Detection

- Flags containers running as root
- Detects privileged containers
- Highlights exposed ports and other risky runtime settings

### 4. Runtime Behavior Monitoring

- Connects to Falco as an external runtime security signal source
- Records Falco availability and maps events to containers when possible

### 5. Reporting System

- Renders a terminal report using Rich
- Supports JSON export for automation or further processing
- Includes an optional lightweight Flask dashboard for viewing saved reports
- Produces a summary of vulnerability, misconfiguration, and runtime event counts

## System Architecture

```text
Docker Containers -> Scanner Engine (Python) -> Trivy / Falco -> Report Generator
```

## Technology Stack

- Container platform: Docker
- Vulnerability scanner: Trivy
- Runtime security tool: Falco
- Backend logic: Python
- Optional web interface: Flask
- Output formats: CLI / JSON

## Project Structure

```text
container-security-scanner/
├── pyproject.toml
├── README.md
└── src/
    └── container_security_scanner/
        ├── cli.py
        ├── dashboard.py
        ├── docker_client.py
        ├── engine.py
        ├── misconfiguration.py
        ├── models.py
        ├── reporting.py
        ├── runtime_monitor.py
        └── vulnerability_scanner.py
```

## Workflow

1. Discover running containers from Docker
2. Extract container and image metadata
3. Scan images with Trivy
4. Analyze runtime configuration for misconfigurations
5. Probe Falco for runtime monitoring signals
6. Aggregate results into terminal and JSON reports

## Setup

### 1. Create a virtual environment

```powershell
python -m venv .venv
.venv\Scripts\activate
```

### 2. Install the project

```powershell
pip install -e .
```

Or install from `requirements.txt`:

```powershell
pip install -r requirements.txt
```

### 3. Install external security tools

- Install Docker Desktop or Docker Engine
- Install Trivy: https://trivy.dev/latest/getting-started/installation/
- Install Falco: https://falco.org/docs/setup/

## Usage

Run the scanner:

```powershell
container-security-scanner
```

Write a JSON report:

```powershell
container-security-scanner --output reports\latest-report.json
```

Skip the CLI table and only emit JSON:

```powershell
container-security-scanner --output reports\latest-report.json --json-only
```

Launch the optional dashboard against a saved report:

```powershell
python -m container_security_scanner.dashboard reports\latest-report.json
```

## Current MVP Notes

- The scanner degrades gracefully if Docker, Trivy, or Falco are not installed
- Falco integration is currently a lightweight probe rather than a live event stream
- Misconfiguration checks focus on high-signal runtime flags and can be expanded later
- The Flask dashboard is intentionally lightweight and reads from generated JSON reports

## Expected Outcome

This project provides a working foundation for a runtime container security tool capable of:

- Scanning live Docker containers
- Detecting vulnerabilities and misconfigurations
- Surfacing runtime monitoring signals
- Presenting results in a structured and actionable format

## Future Enhancements

- CI/CD integration
- Kubernetes support
- Automated remediation guidance
- Real-time dashboard with visual analytics
- Continuous Falco event ingestion and correlation

## Use Case

This tool helps teams strengthen container security during runtime by continuously identifying risk in production-like environments instead of relying only on pre-deployment scans.
