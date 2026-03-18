from __future__ import annotations

import json
from pathlib import Path

from flask import Flask, abort, render_template_string


HTML_TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Container Security Scanner Dashboard</title>
  <style>
    :root {
      --bg: #f6f5ef;
      --card: #fffdf8;
      --text: #16202a;
      --muted: #59636e;
      --border: #d8d2c4;
      --accent: #b54d2e;
      --accent-soft: #f7dfd6;
      --critical: #a61b1b;
      --high: #d95f02;
      --medium: #d9a404;
      --low: #2f7d4a;
    }
    body {
      margin: 0;
      background: linear-gradient(180deg, #f2efe6 0%, #f8f6f1 100%);
      color: var(--text);
      font-family: Georgia, "Times New Roman", serif;
    }
    .wrap {
      max-width: 1100px;
      margin: 0 auto;
      padding: 32px 20px 60px;
    }
    .hero, .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 18px;
      box-shadow: 0 10px 30px rgba(22, 32, 42, 0.05);
    }
    .hero {
      padding: 28px;
      margin-bottom: 24px;
    }
    .hero h1 {
      margin: 0 0 8px;
      font-size: 2rem;
    }
    .hero p {
      margin: 4px 0;
      color: var(--muted);
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }
    .metric {
      padding: 18px;
    }
    .metric strong {
      display: block;
      font-size: 1.8rem;
      margin-top: 6px;
    }
    .containers {
      display: grid;
      gap: 16px;
    }
    .container-card {
      padding: 20px;
    }
    .meta {
      color: var(--muted);
      margin-bottom: 14px;
    }
    .badge {
      display: inline-block;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 0.85rem;
      margin: 0 8px 8px 0;
      background: var(--accent-soft);
      color: var(--accent);
    }
    .sev-Critical { color: var(--critical); }
    .sev-High { color: var(--high); }
    .sev-Medium { color: var(--medium); }
    .sev-Low { color: var(--low); }
    ul {
      padding-left: 20px;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <section class="hero">
      <h1>Container Security Scanner Dashboard</h1>
      <p>Host: {{ report.host }}</p>
      <p>Generated: {{ report.generated_at }}</p>
    </section>

    <section class="grid">
      <article class="card metric">
        <span>Total Containers</span>
        <strong>{{ report.summary.total_containers }}</strong>
      </article>
      <article class="card metric">
        <span>Vulnerabilities</span>
        <strong>{{ vulnerability_total }}</strong>
      </article>
      <article class="card metric">
        <span>Misconfigurations</span>
        <strong>{{ misconfiguration_total }}</strong>
      </article>
      <article class="card metric">
        <span>Runtime Events</span>
        <strong>{{ runtime_total }}</strong>
      </article>
    </section>

    <section class="containers">
      {% for result in report.results %}
      <article class="card container-card">
        <h2>{{ result.container.name }}</h2>
        <div class="meta">
          <div>ID: {{ result.container.container_id }}</div>
          <div>Image: {{ result.container.image }}</div>
          <div>Status: {{ result.container.status }}</div>
        </div>

        {% if result.container.ports %}
        <div>
          {% for port in result.container.ports %}
          <span class="badge">{{ port }}</span>
          {% endfor %}
        </div>
        {% endif %}

        <h3>Findings</h3>
        <ul>
          {% for finding in result.vulnerabilities %}
          <li><span class="sev-{{ finding.severity }}">{{ finding.severity }}</span> vulnerability: {{ finding.vulnerability_id }} in {{ finding.package_name }}</li>
          {% endfor %}
          {% for finding in result.misconfigurations %}
          <li><span class="sev-{{ finding.severity }}">{{ finding.severity }}</span> misconfiguration: {{ finding.title }}</li>
          {% endfor %}
          {% for finding in result.runtime_events %}
          <li><span class="sev-{{ finding.severity }}">{{ finding.severity }}</span> runtime event: {{ finding.message }}</li>
          {% endfor %}
          {% if not result.vulnerabilities and not result.misconfigurations and not result.runtime_events %}
          <li>No findings recorded.</li>
          {% endif %}
        </ul>
      </article>
      {% endfor %}
    </section>
  </div>
</body>
</html>
"""


def create_app(report_path: Path) -> Flask:
    app = Flask(__name__)

    if not report_path.exists():
        raise FileNotFoundError(f"Report file not found: {report_path}")

    @app.get("/")
    def index() -> str:
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            abort(500, description=f"Invalid report JSON: {exc}")

        summary = report.get("summary", {})
        return render_template_string(
            HTML_TEMPLATE,
            report=report,
            vulnerability_total=sum(summary.get("vulnerability_counts", {}).values()),
            misconfiguration_total=sum(summary.get("misconfiguration_counts", {}).values()),
            runtime_total=sum(summary.get("runtime_event_counts", {}).values()),
        )

    return app


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Launch the container scanner dashboard.")
    parser.add_argument("report", type=Path, help="Path to a JSON report generated by the scanner.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()

    app = create_app(args.report)
    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
