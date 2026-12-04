"""fw-audit command-line interface."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional

import typer

from fw_audit import __version__
from fw_audit.classify.engine import ClassificationEngine, load_policy
from fw_audit.graph.flows import build_flows, summary_counts
from fw_audit.pipeline import run_audit, _discover_inputs  # noqa: F401
from fw_audit.policy.loader import load_hosts
from fw_audit.parsers.detector import parse_file

app = typer.Typer(
    name="fw-audit",
    help=(
        "shield-map library CLI (legacy name). "
        "Prefer: shield-map, shield-up, shield-audit."
    ),
    no_args_is_help=True,
)


def _xslt_path() -> Path:
    return Path(__file__).resolve().parent / "report" / "templates" / "audit-report.xsl"


@app.command("version")
def version_cmd() -> None:
    typer.echo(f"shield-map {__version__} (fw-audit package; prefer shield-map CLI)")


@app.command("ingest")
def ingest(
    path: Path = typer.Argument(..., help="File or directory of netstat/ss exports"),
    hosts: Optional[Path] = typer.Option(None, "--hosts", help="hosts.yaml inventory"),
) -> None:
    """Validate inputs and print summary."""
    for file_path, host_key in _discover_inputs(path)[0]:
        host = load_hosts(hosts).get(host_key)
        hid = host.id if host else "H001"
        listeners, connections, parser = parse_file(file_path, hid)
        typer.echo(f"{file_path}: parser={parser} listeners={len(listeners)} sessions={len(connections)} host={host_key}")


@app.command("analyze")
def analyze(
    path: Path = typer.Argument(..., help="File or directory of exports"),
    hosts: Optional[Path] = typer.Option(None, "--hosts"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
    format: str = typer.Option("text", "--format", help="text or json"),
) -> None:
    """Classify listeners and print findings."""
    hosts_map = load_hosts(hosts)
    pol = load_policy(policy)
    engine = ClassificationEngine(pol)
    all_listeners = []

    for file_path, host_key in _discover_inputs(path)[0]:
        host = hosts_map.get(host_key) or Host_fallback(hosts_map, host_key)
        listeners, connections, _ = parse_file(file_path, host.id)
        all_listeners.extend(listeners)

    by_id = {h.id: h for h in hosts_map.values() if h.id.startswith("H")}
    findings = engine.apply_to_listeners(all_listeners, by_id)
    flows = build_flows(all_listeners, by_id)

    if format == "json":
        typer.echo(
            json.dumps(
                {
                    "summary": summary_counts(flows),
                    "findings": [
                        {
                            "code": f.code,
                            "severity": f.severity.value,
                            "message": f.message,
                        }
                        for f in findings
                    ],
                },
                indent=2,
            )
        )
    else:
        typer.echo("Classification summary:")
        for cat, count in summary_counts(flows).items():
            typer.echo(f"  {cat}: {count}")
        typer.echo(f"\nFindings ({len(findings)}):")
        for f in findings:
            typer.echo(f"  [{f.severity.value}] {f.code}: {f.message}")


def Host_fallback(hosts_map, host_key):
    from fw_audit.models import Host

    return Host(id="H001", hostname=host_key, zone="internal")


@app.command("report")
def report(
    path: Path = typer.Argument(..., help="Input path"),
    output_dir: Path = typer.Option(Path("out"), "--output-dir", "-o"),
    hosts: Optional[Path] = typer.Option(None, "--hosts"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
    operator: str = typer.Option("home-lab", "--operator"),
) -> None:
    """Generate XML audit report and ports/protocols matrix."""
    run_audit(
        path,
        output_dir,
        hosts_file=hosts,
        policy_file=policy,
        operator=operator,
        platforms=[],
    )
    typer.echo(f"Report: {output_dir / 'audit-report.xml'}")
    typer.echo(f"Ports/protocols: {output_dir / 'ports-protocols.json'}")


@app.command("generate")
def generate(
    path: Path = typer.Argument(..., help="Input path"),
    output_dir: Path = typer.Option(Path("out"), "--output-dir", "-o"),
    hosts: Optional[Path] = typer.Option(None, "--hosts"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
    platform: str = typer.Option(
        "all",
        "--platform",
        help="windows, nftables, cisco, fail2ban, or all",
    ),
) -> None:
    """Generate firewall rulesets."""
    platforms = _platforms_from_flag(platform)
    ctx = run_audit(
        path,
        output_dir,
        hosts_file=hosts,
        policy_file=policy,
        platforms=platforms,
    )
    for art in ctx.rulesets:
        _echo_artifact(art)


@app.command("html")
def html(
    xml: Path = typer.Argument(..., help="audit-report.xml path"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
) -> None:
    """Transform XML to HTML using XSLT (requires xsltproc)."""
    xsltproc = shutil.which("xsltproc")
    if not xsltproc:
        typer.echo("xsltproc not found; install libxslt.", err=True)
        raise typer.Exit(1)

    out = output or xml.with_suffix(".html")
    xsl = _xslt_path()
    subprocess.run(
        [xsltproc, "-o", str(out), str(xsl), str(xml)],
        check=True,
    )
    typer.echo(f"HTML: {out}")


@app.command("diff")
def diff_cmd(
    baseline: Path = typer.Argument(..., help="Baseline audit-report.xml"),
    current: Path = typer.Argument(..., help="Current audit-report.xml"),
    format: str = typer.Option(
        "text",
        "--format",
        "-f",
        help="Output format: text or json (machine-parseable)",
    ),
    exit_code: bool = typer.Option(
        True,
        "--exit-code/--no-exit-code",
        help="Exit 1 when drift findings are present",
    ),
) -> None:
    """Compare two audit XML snapshots for configuration drift."""
    from fw_audit.diff import diff_paths

    if not baseline.is_file():
        typer.echo(f"Baseline not found: {baseline}", err=True)
        raise typer.Exit(2)
    if not current.is_file():
        typer.echo(f"Current not found: {current}", err=True)
        raise typer.Exit(2)
    if format not in ("text", "json"):
        typer.echo("--format must be text or json", err=True)
        raise typer.Exit(2)

    try:
        result = diff_paths(baseline, current)
    except (ET.ParseError, ValueError, OSError) as exc:
        typer.echo(f"Failed to diff reports: {exc}", err=True)
        raise typer.Exit(2) from exc

    if format == "json":
        typer.echo(result.to_json())
    else:
        typer.echo(result.to_text())

    if exit_code and result.drift_detected:
        raise typer.Exit(1)


@app.command("harden")
def harden_cmd(
    output_dir: Path = typer.Option(Path("out-harden"), "--output-dir", "-o"),
    input_path: Path | None = typer.Option(
        None,
        "--input",
        "-i",
        help="Existing netstat/ss export or imports directory (skip live capture)",
    ),
    hosts: Path | None = typer.Option(None, "--hosts"),
    policy: Path | None = typer.Option(None, "--policy"),
    operator: str = typer.Option("home-lab", "--operator"),
    apply: bool = typer.Option(
        False,
        "--apply/--scripts-only",
        help="Execute install/apply scripts (default: write distro scripts only)",
    ),
    yes: bool = typer.Option(
        False,
        "--yes",
        "-y",
        help=(
            "Assume yes for apply confirmations "
            "(still respects --opencanary/--dns/--drop flags)"
        ),
    ),
    opencanary: bool | None = typer.Option(
        None,
        "--opencanary/--no-opencanary",
        help="Install OpenCanary with defaults (prompt when applying if omitted)",
    ),
    dns: bool | None = typer.Option(
        None,
        "--dns/--no-dns",
        help="Set filtered DNS 1.1.1.2 with 9.9.9.9 backup (prompt when applying if omitted)",
    ),
    drop: bool | None = typer.Option(
        None,
        "--drop/--no-drop",
        help=(
            "Enable Spamhaus DROP nftables blocklist + daily refresh "
            "(prompt when applying if omitted)"
        ),
    ),
    stages: str | None = typer.Option(
        None,
        "--stages",
        help=(
            "Comma-separated stages: "
            "discover,configure,firewall,fail2ban,opencanary,dns,drop,cron"
        ),
    ),
    hostname: str | None = typer.Option(
        None, "--hostname", help="Override hostname label"
    ),
) -> None:
    """Linux harden: netstat → firewall → Fail2ban → OpenCanary → DNS → DROP → cron.

    Detects Red Hat, Ubuntu/Debian, or Arch (including Omarchy) at startup and
    writes tailored install scripts under <output>/harden-scripts/.
    """
    from fw_audit.harden.pipeline import HardenOptions, run_harden
    from fw_audit.harden.stages import parse_stages

    if sys.platform.startswith("win"):
        typer.echo("harden is Linux-only; use generate/all-in-one on Windows.", err=True)
        raise typer.Exit(2)

    try:
        stage_list = parse_stages(stages)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc

    opts = HardenOptions(
        output_dir=output_dir,
        input_path=input_path,
        hosts_file=hosts,
        policy_file=policy,
        operator=operator,
        apply=apply,
        yes=yes,
        install_opencanary=opencanary,
        update_dns=dns,
        install_drop=drop,
        stages=stage_list,
        hostname=hostname,
    )

    def _echo(msg: str) -> None:
        typer.echo(msg)

    def _confirm(prompt: str, default: bool) -> bool:
        return typer.confirm(prompt, default=default)

    result = run_harden(opts, echo=_echo, confirm=_confirm)
    failed = [s for s in result.stages if s.status == "failed"]
    if failed:
        raise typer.Exit(1)


@app.command("all-in-one")
def all_in_one(
    path: Path = typer.Argument(..., help="Input file or directory"),
    output_dir: Path = typer.Option(Path("out"), "--output-dir", "-o"),
    hosts: Optional[Path] = typer.Option(None, "--hosts"),
    policy: Optional[Path] = typer.Option(None, "--policy"),
    operator: str = typer.Option("home-lab", "--operator"),
    platform: str = typer.Option("all", "--platform"),
    export_dot: bool = typer.Option(True, "--dot/--no-dot", help="Export Graphviz DOT"),
) -> None:
    """Generate rulesets, XML report, ports/protocols matrix, and HTML (if xsltproc available)."""
    platforms = _platforms_from_flag(platform)

    ctx = run_audit(
        path,
        output_dir,
        hosts_file=hosts,
        policy_file=policy,
        operator=operator,
        platforms=platforms,
        export_dot=export_dot,
    )
    xml_path = output_dir / "audit-report.xml"
    typer.echo(f"XML report: {xml_path}")
    typer.echo(f"Ports/protocols: {output_dir / 'ports-protocols.json'}")
    typer.echo(f"Listeners: {len(ctx.listeners)} | Findings: {len(ctx.findings)}")

    if shutil.which("xsltproc"):
        html_path = output_dir / "audit-report.html"
        subprocess.run(
            [shutil.which("xsltproc"), "-o", str(html_path), str(_xslt_path()), str(xml_path)],
            check=True,
        )
        typer.echo(f"HTML report: {html_path}")
    else:
        typer.echo("Skipping HTML (install xsltproc for audit-report.html)")

    for art in ctx.rulesets:
        _echo_artifact(art)


def _echo_artifact(art) -> None:
    """Print a generated artifact with a type-appropriate label."""
    if art.platform == "opencanary":
        typer.echo(f"OpenCanary: {art.path} ({art.rule_count} suggested ports)")
    elif art.format == "jail.d":
        typer.echo(f"Fail2ban: {art.path} ({art.rule_count} jails)")
    else:
        typer.echo(f"Ruleset: {art.path} ({art.rule_count} rules)")


def _platforms_from_flag(platform: str) -> list[str]:
    """Map --platform flag to generator platform list (backward compatible)."""
    platforms: list[str] = []
    if platform in ("all", "windows"):
        platforms.append("windows")
    if platform in ("all", "nftables", "linux"):
        platforms.append("nftables")
    if platform in ("all", "cisco"):
        platforms.append("cisco")
    if platform in ("all", "fail2ban"):
        platforms.append("fail2ban")
    # nftables alone also pulls Fail2ban drop-ins (nftables banaction).
    if platform in ("nftables", "linux") and "fail2ban" not in platforms:
        platforms.append("fail2ban")
    return platforms


def main() -> None:
    app()


if __name__ == "__main__":
    main()


@app.command("init")
def init_firewall(
    output_dir: Path = typer.Option(Path("out-init"), "--output-dir", "-o"),
    answers: Optional[Path] = typer.Option(
        None,
        "--answers",
        help="YAML answers file (non-interactive)",
    ),
    non_interactive: bool = typer.Option(
        False,
        "--non-interactive",
        help="Require --answers; no prompts",
    ),
    platform: str = typer.Option(
        "auto",
        "--platform",
        help="auto, windows, nftables, or all",
    ),
    operator: str = typer.Option("home-lab", "--operator"),
) -> None:
    """Phase 1a: interactive wizard for secure initial firewall config."""
    from fw_audit.init.pipeline import run_init
    from fw_audit.init.wizard import load_or_wizard

    intent = load_or_wizard(answers, non_interactive)
    platforms: list[str] | None = None
    if platform == "windows":
        platforms = ["windows"]
    elif platform in ("nftables", "linux"):
        platforms = ["nftables"]
    elif platform == "all":
        platforms = ["windows", "nftables"]

    ctx = run_init(intent, output_dir, platforms=platforms, operator=operator)
    typer.echo(f"Init profile saved: {output_dir / 'init-profile.yaml'}")
    typer.echo(f"XML report: {output_dir / 'audit-report.xml'}")
    typer.echo(f"Planned rules: {len(ctx.listeners)} listeners | Findings: {len(ctx.findings)}")
    for art in ctx.rulesets:
        typer.echo(f"Ruleset: {art.path}")
    typer.echo(f"Read: {output_dir / 'INIT-README.txt'}")
