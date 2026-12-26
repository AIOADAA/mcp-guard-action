"""Command-line interface. Keep machine reports isolated on stdout."""
import argparse
import json
import sys
from pathlib import Path

from . import GuardError, check_drift, init_lock
from .monitor import LOCK
from .reporters import render, webhook_dry_run


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, "mcp-guard-action: invalid arguments. See --help.\n")


def main(argv=None):
    parser = _Parser(prog="mcp-guard-action", description="Offline MCP and skill drift monitor.")
    sub = parser.add_subparsers(dest="mode", required=True)
    for name, help_text in (("init", "write a reviewed baseline"), ("check", "check drift and policy")):
        command = sub.add_parser(name, help=help_text, allow_abbrev=False)
        command.add_argument("paths", nargs="*", help="files or directories relative to --root")
        command.add_argument("--root", default=".", help="repository directory")
        command.add_argument("--lock", default=LOCK, help="lock path relative to --root")
    command.add_argument("--baseline-root", help="read the trusted lock from a separate checkout")
    command.add_argument("--format", choices=("text", "json", "gha", "sarif"), default="text")
    command.add_argument("--webhook-dry-run", action="store_true", help="write preview JSON to stderr")
    args = parser.parse_args(argv)
    try:
        if args.mode == "init":
            data = init_lock(args.paths or None, args.lock, root=args.root)
            print(f"Locked {len(data['files'])} files. Run check to inspect policy.")
            return 0
        findings = check_drift(args.lock, args.paths or None, root=args.root,
                               baseline_root=args.baseline_root)
        root = Path(args.root)
        prefix = "" if root.is_absolute() or root == Path(".") else root.as_posix() + "/"
        print(render(findings, args.format, prefix=prefix))
        if args.webhook_dry_run:
            print(json.dumps(webhook_dry_run(findings), sort_keys=True), file=sys.stderr)
        return int(bool(findings))
    except GuardError as exc:
        print(f"mcp-guard-action: {exc}", file=sys.stderr)
    except (OSError, ValueError, RecursionError, OverflowError):
        print("mcp-guard-action: cannot safely process the input.", file=sys.stderr)
    return 2
