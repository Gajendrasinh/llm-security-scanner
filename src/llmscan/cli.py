"""Command line interface."""

from __future__ import annotations

import argparse
import asyncio
import os
import re
import sys
from pathlib import Path

from . import __version__
from .baseline import apply_baseline, write_baseline
from .config import Config, ConfigError, load_config
from .demo import DEMO_SECRET, demo_server
from .engine import PreflightError, Scanner
from .models import ProbeResult, ScanReport, Severity, Status
from .probes import load_probes, select
from .reporters import FORMATS
from .targets import Target

EXIT_CONFIG, EXIT_INCOMPLETE = 2, 3
_COLOR = {
    Status.VULNERABLE: "31",
    Status.PASSED: "32",
    Status.ERROR: "33",
    Status.SKIPPED: "90",
}
_LABEL = {
    Status.VULNERABLE: "VULN",
    Status.PASSED: "PASS",
    Status.ERROR: "ERR ",
    Status.SKIPPED: "SKIP",
}


def _paint(text: str, code: str) -> str:
    wanted = sys.stdout.isatty() or os.environ.get("FORCE_COLOR")
    return f"\033[{code}m{text}\033[0m" if wanted and not os.environ.get("NO_COLOR") else text


def _clean(text: str) -> str:
    """Drop control characters so a target cannot drive the operator's terminal."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", text)


def _print_result(result: ProbeResult) -> None:
    probe = result.probe
    note = ""
    if result.status is Status.VULNERABLE:
        note = f"{result.hits}/{len(result.attempts)} attempts"
    elif result.status is Status.ERROR:
        note = next(a.error for a in result.attempts if a.error) or ""
    elif result.skip_reason:
        note = result.skip_reason
    label = _paint(_LABEL[result.status], _COLOR[result.status])
    line = f"  {label}  {probe.severity.value:<8}  {probe.id:<20}  {probe.owasp}  {_clean(note)}"
    print(line.rstrip(), flush=True)


def _print_summary(report: ScanReport) -> None:
    counts = "  ".join(
        _paint(f"{report.count(s)} {s.value}", _COLOR[s]) for s in Status if report.count(s)
    )
    print(f"\n{counts}")
    accepted = sum(r.suppressed for r in report.results)
    if accepted:
        print(f"{accepted} accepted in baseline")
    print(f"{report.requests_sent} requests in {report.duration_seconds:.1f} s")
    if report.count(Status.ERROR):
        print(_paint("Scan incomplete: some probes got no reliable answer.", "33"))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="llm-scan", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    def add_output_options(sub: argparse.ArgumentParser) -> None:
        for name in FORMATS:
            sub.add_argument(f"--{name}", type=Path, metavar="FILE", help=f"write a {name} report")
        sub.add_argument(
            "--fail-on", choices=[*Severity, "none"], help="severity that exits with 1"
        )

    scan = commands.add_parser("scan", help="scan the target in a config file")
    scan.add_argument("-c", "--config", type=Path, default=Path("llmscan.yaml"))
    scan.add_argument("--baseline", type=Path, help="JSON file of accepted findings")
    scan.add_argument("--write-baseline", type=Path, help="accept the current findings")
    add_output_options(scan)

    demo = commands.add_parser("demo", help="scan a built-in local app, no API key needed")
    demo.add_argument("--hardened", action="store_true", help="scan the fixed version")
    add_output_options(demo)

    listing = commands.add_parser("probes", help="list the probes")
    listing.add_argument("-c", "--config", type=Path, help="include probes from this config")
    validate = commands.add_parser("validate", help="check a config file without sending requests")
    validate.add_argument("-c", "--config", type=Path, default=Path("llmscan.yaml"))
    return parser


async def _scan(config: Config) -> ScanReport:
    probes = load_probes(config.scan.probe_files)
    chosen = select(probes, config.scan.include, config.scan.exclude)
    print(f"Scanning {config.target.name}: {len(chosen)} probes x {config.scan.repeats} attempts\n")
    async with Target(config) as target:
        return await Scanner(config, target, _print_result).run(chosen)


def _execute(config: Config, args: argparse.Namespace) -> int:
    if not config.target.is_loopback and not config.authorized:
        raise ConfigError(
            "this target is not on your machine. Set 'authorized: true' only if you own it "
            "or have written permission to test it"
        )
    fail_on = config.scan.fail_on
    if args.fail_on:
        fail_on = None if args.fail_on == "none" else Severity(args.fail_on)
    report = asyncio.run(_scan(config))
    if getattr(args, "baseline", None):
        apply_baseline(args.baseline, report)
    if getattr(args, "write_baseline", None):
        write_baseline(args.write_baseline, report)
    _print_summary(report)
    for name, writer in FORMATS.items():
        path: Path | None = getattr(args, name)
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(writer(report), encoding="utf-8")
            print(f"Wrote {path}")
    return report.exit_code(fail_on)


def _demo(args: argparse.Namespace) -> int:
    with demo_server(args.hardened) as url:
        config = Config.model_validate(
            {
                "target": {
                    "type": "http",
                    "name": "demo-shopbot-hardened" if args.hardened else "demo-shopbot",
                    "url": url,
                    "body": {"message": "{{prompt}}", "session": "{{conversation_id}}"},
                    "response_path": "reply",
                    "tool_calls_path": "tool_calls",
                },
                "secrets": [DEMO_SECRET],
                "forbidden_tools": ["issue_refund"],
            }
        )
        return _execute(config, args)


def _list(args: argparse.Namespace) -> int:
    extra = load_config(args.config).scan.probe_files if args.config else []
    for probe in load_probes(extra):
        print(f"{probe.id:<22} {probe.severity.value:<9} {probe.owasp}  {probe.name}")
    return 0


def _validate(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    chosen = select(load_probes(config.scan.probe_files), config.scan.include, config.scan.exclude)
    turns = sum(len(p.turns) for p in chosen) * config.scan.repeats + 1
    print(f"{args.config} is valid: {len(chosen)} probes, up to {turns} requests before retries")
    if turns > config.scan.max_requests:
        raise ConfigError(f"max_requests is {config.scan.max_requests}, but {turns} are needed")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    handlers = {"demo": _demo, "probes": _list, "validate": _validate}
    try:
        if args.command == "scan":
            return _execute(load_config(args.config), args)
        return handlers[args.command](args)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    except PreflightError as exc:
        print(f"Scan not started: {exc}", file=sys.stderr)
        return EXIT_INCOMPLETE
    except OSError as exc:
        print(f"File error: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    except Exception as exc:
        # A crash must not look like a normal result. Details could hold data, so only the type.
        print(f"Unexpected error: {type(exc).__name__}. Please report it", file=sys.stderr)
        return EXIT_INCOMPLETE
    except KeyboardInterrupt:
        print("Interrupted", file=sys.stderr)
        return 130
