"""Offline renderers. Reports use catalog messages, never matched strings."""
import json
import os
from collections import Counter
from urllib.parse import quote_from_bytes

from . import __version__
from .monitor import RULES

SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json"


def _valid_line(value):
    if type(value) is not int or value < 1:
        raise ValueError("Finding line must be a positive integer.")
    return value


def _sanitize_finding(item):
    code = item["rule"]
    if code not in RULES:
        raise ValueError(f"Unknown rule code: {code!r}")
    line = _valid_line(item["line"])
    path = str(item["path"])
    return {"rule": code, "path": path, "line": line, "message": RULES[code]}


def _escape(value):
    return (value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            .replace(":", "%3A").replace(",", "%2C"))


def _safe_text_path(value):
    return json.dumps(str(value), ensure_ascii=True)


def gha(findings, prefix=""):
    rows = []
    for raw in findings:
        finding = _sanitize_finding(raw)
        code, line = finding["rule"], finding["line"]
        path = _escape(prefix + finding["path"])
        rows.append(f"::error file={path},line={line},title={code}::{RULES[code]}")
    return "\n".join(rows) or "::notice::MCP Guard found no issues."


def sarif(findings):
    items = [_sanitize_finding(item) for item in findings]
    codes = sorted({f["rule"] for f in items})
    rules = [{"id": code, "shortDescription": {"text": RULES[code]},
              "defaultConfiguration": {"level": "error"}} for code in codes]
    driver = {"name": "mcp-guard-action", "semanticVersion": __version__, "rules": rules}
    results = []
    for item in items:
        code = item["rule"]
        norm_path = item["path"].replace("\\", "/") if os.name == "nt" else item["path"]
        location = {"artifactLocation": {"uri": quote_from_bytes(os.fsencode(norm_path), safe="/")},
                    "region": {"startLine": item["line"]}}
        results.append({"ruleId": code, "ruleIndex": codes.index(code), "level": "error",
                        "message": {"text": RULES[code]},
                        "locations": [{"physicalLocation": location}]})
    return {"$schema": SCHEMA, "version": "2.1.0",
            "runs": [{"tool": {"driver": driver}, "results": results}]}


def webhook_dry_run(findings):
    counts = Counter(f["rule"] for f in findings if f["rule"] in RULES)
    summary = ", ".join(f"{key}={counts[key]}" for key in sorted(counts))
    message = f"MCP Guard | {len(findings)} findings" + (f" | {summary}" if counts else "")
    return {"discord": {"content": message, "allowed_mentions": {"parse": []}},
            "slack": {"text": message}}


def render(findings, fmt="text", *, prefix=""):
    items = [_sanitize_finding(f) for f in findings]
    if fmt == "gha":
        return gha(items, prefix)
    if fmt == "sarif":
        data = sarif(items)
    elif fmt == "json":
        data = {"count": len(items), "findings": items}
    elif fmt == "text":
        rows = [f"FINDING {_safe_text_path(f['path'])}:{f['line']} [{f['rule']}] {RULES[f['rule']]}" for f in items]
        return "\n".join(rows) or "MCP Guard clean."
    else:
        raise ValueError("Unknown report format.")
    return json.dumps(data, indent=2, sort_keys=True)
