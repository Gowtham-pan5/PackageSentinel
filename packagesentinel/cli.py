from __future__ import annotations

import json
import os
from pathlib import Path

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from packagesentinel.client import PackageSentinelClient

app = typer.Typer(no_args_is_help=True, help="PackageSentinel - version-aware package security research prototype")
console = Console()

pip_app = typer.Typer(no_args_is_help=True, help="PackageSentinel-controlled PyPI/pip commands")
npm_app = typer.Typer(no_args_is_help=True, help="PackageSentinel-controlled npm commands")


def _client(api_url: str | None, token: str | None) -> PackageSentinelClient:
    return PackageSentinelClient(api_url, token)


def _split_package_version(ecosystem: str, package: str, version: str | None):
    if version:
        return package, version
    if ecosystem == "pypi" and "==" in package:
        name, exact = package.rsplit("==", 1)
        return name, exact or None
    if ecosystem == "npm":
        # Scoped npm names contain one @ before the package name; version separator is after the final '/'.
        slash = package.rfind("/")
        at = package.rfind("@")
        if at > slash:
            return package[:at], package[at + 1:] or None
    return package, version


def _save_reports(client: PackageSentinelClient, report: dict, output_dir: Path) -> tuple[Path, Path]:
    report_id = report["report_id"]
    safe_package = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in report["package"])
    stem = f"PackageSentinel_{report['ecosystem']}_{safe_package}_{report['candidate_version']}_{report_id}"
    pdf_path = client.download_pdf(report_id, output_dir / f"{stem}.pdf")
    json_path = client.download_json(report_id, output_dir / f"{stem}.json")
    return pdf_path, json_path



def _run_install_gate(
    ecosystem: str,
    package: str,
    version: str | None,
    api_url: str | None,
    token: str | None,
    output_dir: Path,
) -> None:
    """Analyse an install request in the sandbox; never install on the caller host."""
    try:
        client = _client(api_url, token)
        resolved_package, resolved_version = _split_package_version(ecosystem, package, version)
        if not resolved_package or any(ch in resolved_package for ch in "\\\x00\r\n"):
            raise ValueError("Invalid package name")
        with console.status(
            f"{ecosystem.upper()} installation paused. Analysing {resolved_package} in the isolated sandbox..."
        ):
            report = client.analyze(ecosystem, resolved_package, resolved_version, run_sandbox=True)
            pdf_path, json_path = _save_reports(client, report, output_dir)
        _display(report, pdf_path, json_path)
        console.print(
            "[yellow]Sandbox-only mode:[/yellow] the package was analysed in the sandbox, "
            "but was NOT installed on this Linux/Windows host. Host installation is not implemented yet."
        )
        if report["decision"] == "BLOCK":
            raise typer.Exit(3)
        if report["decision"] == "REVIEW":
            raise typer.Exit(4)
        # Exit 5: analysis returned ALLOW, but no host install was attempted.
        raise typer.Exit(5)
    except typer.Exit:
        raise
    except Exception as exc:
        console.print(f"[red]Installation gate failed closed:[/red] {exc}")
        raise typer.Exit(2)

def _display(report: dict, pdf_path: Path, json_path: Path):
    table = Table(title="PackageSentinel analysis result")
    table.add_column("Field", style="cyan")
    table.add_column("Value")
    table.add_row("Package", f"{report['ecosystem']}:{report['package']}")
    table.add_row("Release pair", f"{report.get('previous_version') or 'N/A'} -> {report['candidate_version']}")
    table.add_row("Decision", report["decision"])
    table.add_row("Risk", f"{report['risk_label']} ({report['risk_score']}/100)")
    table.add_row("Analysis complete", str(report["analysis_complete"]))
    table.add_row("PDF report", str(pdf_path))
    table.add_row("JSON evidence", str(json_path))
    console.print(table)


@pip_app.command("install")
def pip_install(
    package: str = typer.Argument(..., help="One PyPI package, optionally with ==VERSION"),
    version: str | None = typer.Option(None, "--version", "-v", help="Exact PyPI version"),
    api_url: str = typer.Option("http://127.0.0.1:8765", help="Analysis API URL"),
    token: str = typer.Option("", envvar="PACKAGESENTINEL_API_TOKEN", help="Worker bearer token"),
    output_dir: Path = typer.Option(Path("reports"), help="Where to save PDF and JSON reports"),
):
    """Gate a pip-style install request, for example: packagesentinel pip install requests."""
    _run_install_gate("pypi", package, version, api_url, token, output_dir)


@npm_app.command("install")
def npm_install(
    package: str = typer.Argument(..., help="One npm package, optionally with @VERSION"),
    version: str | None = typer.Option(None, "--version", "-v", help="Exact npm version"),
    api_url: str = typer.Option("http://127.0.0.1:8765", help="Analysis API URL"),
    token: str = typer.Option("", envvar="PACKAGESENTINEL_API_TOKEN", help="Worker bearer token"),
    output_dir: Path = typer.Option(Path("reports"), help="Where to save PDF and JSON reports"),
):
    """Gate an npm-style install request, for example: packagesentinel npm install express."""
    _run_install_gate("npm", package, version, api_url, token, output_dir)


app.add_typer(pip_app, name="pip")
app.add_typer(npm_app, name="npm")

@app.command()
def health(
    api_url: str = typer.Option("http://127.0.0.1:8765", help="Analysis API URL"),
    token: str = typer.Option("", envvar="PACKAGESENTINEL_API_TOKEN", help="Worker bearer token"),
):
    """Check whether the configured PackageSentinel analysis worker is reachable."""
    try:
        console.print_json(json.dumps(_client(api_url, token).health()))
    except Exception as exc:
        console.print(f"[red]Worker unavailable:[/red] {exc}")
        raise typer.Exit(2)


@app.command()
def scan(
    ecosystem: str = typer.Argument(..., help="pypi or npm"),
    package: str = typer.Argument(..., help="Package name"),
    version: str | None = typer.Option(None, "--version", "-v", help="Exact version; defaults to registry latest"),
    no_sandbox: bool = typer.Option(False, "--no-sandbox", help="Static-only mode; verdict will be incomplete"),
    api_url: str = typer.Option("http://127.0.0.1:8765", help="Analysis API URL"),
    token: str = typer.Option("", envvar="PACKAGESENTINEL_API_TOKEN", help="Worker bearer token"),
    output_dir: Path = typer.Option(Path("reports"), help="Where to save the PDF and JSON reports"),
):
    """Analyse a package and compare its candidate release with its predecessor."""
    if ecosystem not in ("pypi", "npm"):
        console.print("[red]Ecosystem must be 'pypi' or 'npm'.[/red]")
        raise typer.Exit(2)
    try:
        client = _client(api_url, token)
        resolved_package, resolved_version = _split_package_version(ecosystem, package, version)
        with console.status("Collecting releases, inspecting source and running isolated sandbox analysis..."):
            report = client.analyze(ecosystem, resolved_package, resolved_version, run_sandbox=not no_sandbox)
            pdf_path, json_path = _save_reports(client, report, output_dir)
        _display(report, pdf_path, json_path)
        raise typer.Exit(0 if report["decision"] == "ALLOW" else (3 if report["decision"] == "BLOCK" else 4))
    except typer.Exit:
        raise
    except Exception as exc:
        console.print(f"[red]Scan failed:[/red] {exc}")
        raise typer.Exit(2)


@app.command()
def gate(
    ecosystem: str = typer.Argument(..., help="pypi or npm"),
    package: str = typer.Argument(..., help="Package name"),
    version: str | None = typer.Option(None, "--version", "-v", help="Exact version"),
    api_url: str = typer.Option("http://127.0.0.1:8765", help="Analysis API URL"),
    token: str = typer.Option("", envvar="PACKAGESENTINEL_API_TOKEN", help="Worker bearer token"),
    output_dir: Path = typer.Option(Path("reports"), help="Where to save reports"),
):
    """Gate an installation request by testing the package in the sandbox only."""
    if ecosystem not in ("pypi", "npm"):
        raise typer.BadParameter("Ecosystem must be 'pypi' or 'npm'.")
    _run_install_gate(ecosystem, package, version, api_url, token, output_dir)

@app.command()
def server(
    host: str = typer.Option("127.0.0.1", help="Bind address; use 0.0.0.0 only with a bearer token and TLS proxy"),
    port: int = typer.Option(8765, help="API port"),
):
    """Start the analysis API on a Linux sandbox worker (or localhost for development)."""
    if host not in ("127.0.0.1", "localhost", "::1") and not os.getenv("PACKAGESENTINEL_API_TOKEN"):
        console.print("[red]Refusing remote bind without PACKAGESENTINEL_API_TOKEN.[/red]")
        raise typer.Exit(2)
    uvicorn.run("packagesentinel.api:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    app()
