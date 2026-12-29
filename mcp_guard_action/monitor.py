"""Static, offline MCP and skill drift checks. No target code is imported."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import stat
import tempfile
import unicodedata
from pathlib import Path, PureWindowsPath
from urllib.parse import unquote, urlsplit

MCP_CONFIG_PATHS = (".mcp.json", ".vscode/mcp.json", "mcp.json", ".cursor/mcp.json", "claude_desktop_config.json")
DEFAULT_PATHS = (*MCP_CONFIG_PATHS, "skills")
LOCK = "mcp.lock.json"
MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_FILES = 5000
RULES = {
    "ADDED": "New file. Review its source before refreshing the lock.",
    "REMOVED": "Locked file is missing. Confirm the deletion.",
    "MODIFIED": "File bytes changed. Review the diff.",
    "TOOL_RUG_PULL": "Description set changed. Review tool instructions and permissions.",
    "UNPINNED_NPX": "Pin each npx package to an exact release.",
    "UNPINNED_UVX": "Pin the uvx tool and explicit dependencies to exact releases.",
    "PLAINTEXT_HTTP": "Non-loopback HTTP endpoint. Use HTTPS.",
    "IMDS": "Metadata service address detected. Review endpoint access.",
    "HARDCODED_SECRET": "Possible literal credential. Remove it and rotate if exposed.",
    "SR-09": "Shell indicator inside an HTML comment. Inspect the hidden instructions.",
    "LOCK_CHANGED": "Candidate lock differs from the trusted baseline or is missing.",
}


class GuardError(ValueError):
    """Safe to print. Never include target bytes or parser exceptions."""


def _kind(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise GuardError("Symlinks and reparse points are forbidden.")
    if stat.S_ISDIR(info.st_mode):
        return "dir"
    if not stat.S_ISREG(info.st_mode):
        raise GuardError("Special files are forbidden.")
    return "file"


def _path(value):
    name = os.fspath(value)
    if not isinstance(name, str) or not name or any(
        unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for c in name
    ):
        raise GuardError("Invalid path.")
    win = PureWindowsPath(name)
    path = Path(name)
    if ".." in path.parts or ".." in win.parts or (win.anchor and not path.is_absolute()):
        raise GuardError("Parent traversal and foreign roots are forbidden.")
    if (os.name != "nt" and "\\" in name) or any(
        ":" in p or p.endswith((" ", ".")) for p in path.parts if p != path.anchor
    ):
        raise GuardError("Ambiguous path.")
    if _TOKEN.search(name) or _ASSIGN.search(name) or "##[" in name:
        raise GuardError("Potential credential or workflow command in a path.")
    return path


def _root(value):
    path = _path(value).absolute()
    for item in (*reversed(path.parents), path):
        if _kind(item) != "dir":
            raise GuardError("Repository root must be an existing directory.")
    return path


def _local(root, value):
    path = root / _path(value)
    if not path.is_relative_to(root) or path == root:
        raise GuardError("Expected a path inside the repository.")
    for parent in reversed(path.relative_to(root).parents):
        if parent != Path(".") and _kind(root / parent) == "file":
            raise GuardError("File in place of a directory.")
    _kind(path)
    return path


def _scope(root, paths):
    if isinstance(paths, (str, os.PathLike)):
        paths = [paths]
    values = set()
    for value in DEFAULT_PATHS if paths is None else paths:
        if root / _path(value) == root:
            values.update(DEFAULT_PATHS)
        else:
            values.add(_local(root, value).relative_to(root).as_posix())
    if not values:
        raise GuardError("Empty scan scope.")
    return sorted(values)


def _read(path):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as fp:
        if not stat.S_ISREG(os.fstat(fp.fileno()).st_mode):
            raise GuardError("Expected a regular file.")
        raw = fp.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise GuardError("File exceeds the size limit.")
    return raw


def _object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise GuardError("Duplicate JSON key.")
    return obj


def _invalid_constant(_):
    raise GuardError("Invalid JSON number.")


def _json(raw):
    try:
        return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_object,
                          parse_constant=_invalid_constant)
    except (ValueError, RecursionError):
        raise GuardError("Expected valid UTF-8 JSON with unique keys.") from None


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _encode(data):
    return (json.dumps(data, sort_keys=True, ensure_ascii=True, indent=2) + "\n").encode()


# The patterns below identify indicators only. Matches never become output strings.
_HTTP = re.compile(r"""(?i)\bhttps?://[^\s<>"'`]+""")
_METADATA = {"metadata.google.internal", "metadata.goog", "169.254.169.254",
             "169.254.170.2", "100.100.100.200", "fd00:ec2::254"}
_HOST_TOKEN = re.compile(
    r"(?i)(?<![\w.-])(?:metadata\.[\w.-]+|(?<!:)[a-f0-9]{0,4}:[a-f0-9]{0,4}:[a-f0-9.:]+(?:%[\w.-]+)?|"
    r"(?<!::)[0-9][a-f0-9x.]*)(?![\w.-])"
)
_COMMENT = re.compile(r"<!--(.*?)(?:-->|$)", re.DOTALL)
_SHELL = re.compile(
    r"\bIFS\b|\beval\b|\bbase64\s+(?:-d|--decode)\s*\|\s*(?:/[\w./-]+/)?(?:ba|da|z|k)?sh\b",
    re.IGNORECASE,
)
_KEY = (r"(?:[a-z0-9_-]{0,90}[_-])?(?:(?:api|secret)[_-]?key|access[_-]?key(?:[_-]?id)?|"
        r"(?:access|refresh|auth|bearer|private|client)?[_-]?(?:token|secret)|"
        r"password|passwd|authorization|private[_-]?key|credential)")
_SENSITIVE = re.compile(_KEY, re.IGNORECASE)
_VALUE = r"""(\$?\{\{[^{}\r\n]+\}\}|[^\s,;"'`]+)"""
_ASSIGN = re.compile(
    r"""(?ix)(?<![\w-])(--)?["']?""" + _KEY +
    r"""["']?(?:\s*[:=]\s*|(?(1)[ \t]+|(?!)))(?:(?:bearer|basic)[ \t]+)?"""
    r"""(?:"([^"\n]*)"|'([^'\n]*)'|""" + _VALUE + ")"
)
_REF = re.compile(
    r"""(?ix)(?:\$(?:[a-z_]\w*|\{\{[^{}\r\n]+\}\}|\{[^{}\r\n]+\})|"""
    r"""\{\{[^{}\r\n]+\}\}|%[a-z_]\w*%|<[^<>\r\n]+>|"""
    r"""(?:os\.)?(?:getenv|environ(?:\.get)?)\s*[\[(].*|[x*]{3,}|"""
    r"""redacted|\[redacted\]|changeme|your[_-][\w-]+|example|placeholder|null|none)"""
)
_TOKEN = re.compile(
    r"(?i)\b(?:gh[pousr]_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|"
    r"sk-[a-z0-9_-]{12,}|xox[baprs]-[a-z0-9-]{12,}|AKIA[A-Z0-9]{16})\b|"
    r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----"
)
_BEARER = re.compile(r"(?i)\bbearer[ \t]+" + _VALUE)
_RUNNER = re.compile(r"(?i)(?<![\w.-])(npx|uvx)(?:\.(?:exe|cmd))?(?=\s|$)")
_NPM = re.compile(r"(?:@[\w.-]+/)?[\w.-]+@v?\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?")
_UV = re.compile(r"[\w.-]+(?:\[[\w.,-]+\])?(?:==|@)v?\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)?", re.IGNORECASE)


def _literal(value):
    value = re.sub(r"(?i)^(?:bearer|basic)\s+", "", value.strip()).strip()
    return bool(value and not _REF.fullmatch(value))


def _parse_whatwg_ipv4(host):
    """Parse standard dotted, decimal, hex, or octal IPv4 literal offline (no DNS)."""
    if not host or any(ch.isspace() for ch in host):
        return None
    parts = host.split(".")
    if len(parts) > 4:
        return None
    nums = []
    for part in parts:
        if not part:
            return None
        try:
            if re.fullmatch(r"0[xX][0-9a-fA-F]+", part):
                nums.append(int(part, 16))
            elif part.startswith("0") and len(part) > 1 and part.isascii() and part.isdigit():
                nums.append(int(part, 8))
            elif part.isascii() and part.isdigit():
                nums.append(int(part, 10))
            else:
                return None
        except ValueError:
            return None
    if any(n < 0 for n in nums):
        return None
    if len(parts) == 1:
        val = nums[0]
        if val > 0xFFFFFFFF:
            return None
        return ipaddress.IPv4Address(val)
    if any(n > 255 for n in nums[:-1]):
        return None
    last = nums[-1]
    rem_bits = 8 * (5 - len(parts))
    if last >= (1 << rem_bits):
        return None
    val = last
    for idx, n in enumerate(nums[:-1]):
        val += n << (8 * (3 - idx))
    return ipaddress.IPv4Address(val)


def _host_identity(host):
    """Return canonical host and loopback status without resolving names."""
    host = host.lower().rstrip(".")
    if ":" in host:
        literal, separator, zone = host.partition("%")
        if separator and not re.fullmatch(r"[a-z0-9_.~-]+", zone):
            return host, False
        try:
            ipv6 = ipaddress.IPv6Address(literal)
        except ValueError:
            return host, False
        addr = ipv6.ipv4_mapped or ipv6
    else:
        addr = _parse_whatwg_ipv4(host)
        if addr is None:
            return host, host == "localhost"
    return str(addr), addr.is_loopback


def _endpoint(url):
    http = url.lower().startswith("http://")
    local = False
    try:
        parts = urlsplit(url)
        if parts.password and _literal(parts.password):
            yield "HARDCODED_SECRET"
        raw = parts.hostname or ""
        if ":" in raw:
            # Bracketed IPv6 may use a literal % or %25 before the interface name.
            host = raw.replace("%25", "%", 1)
            ambiguous = False
        else:
            # Recognize escaped percent signs for metadata detection only. Never
            # grant a loopback exemption to a double-encoded or malformed host.
            host = unquote(re.sub(r"%25(?=[0-9a-fA-F]{2})", "%", raw))
            ambiguous = "%25" in raw or "%" in host
        identity, local = _host_identity(host)
        local = local and not ambiguous
        if identity in _METADATA:
            yield "IMDS"
    except ValueError:
        pass
    if http and (not local or "\\" in url):
        yield "PLAINTEXT_HTTP"


_UV_UNVERIFIABLE_FLAGS = frozenset({
    "-r", "--requirement", "--requirements", "--with-requirements",
    "-e", "--editable", "--with-editable",
})


def _pinned(runner, args):
    exact = _NPM if runner == "npx" else _UV
    packages, extras = [], []
    it = iter(args)
    for arg in it:
        key, eq, value = arg.partition("=")
        if runner == "uvx" and (key in _UV_UNVERIFIABLE_FLAGS or (key.startswith("-r") and key != "-r")):
            return False
        if key in ("--package", "-p", "--from", "--with"):
            dest = extras if key == "--with" else packages
            dest.append(value if eq else next(it, ""))
        elif key in ("--python", "--index", "--registry", "--cache", "--npm-version"):
            if not eq:
                next(it, None)
        elif not arg.startswith("-"):
            if not packages:
                packages.append(arg)
            break
    return bool(packages) and all(exact.fullmatch(x) for x in packages + extras)


def _command(command, args):
    match = _RUNNER.fullmatch(re.split(r"[/\\]", command.strip())[-1])
    if match and not _pinned(match[1].lower(), args):
        yield "UNPINNED_" + match[1].upper()


def _text_rules(text):
    for match in _HTTP.finditer(text):
        yield from _endpoint(match[0])
    if any(_host_identity(m[0])[0] in _METADATA for m in _HOST_TOKEN.finditer(text)):
        yield "IMDS"
    if _TOKEN.search(text) or any(_literal(m[1]) for m in _BEARER.finditer(text)):
        yield "HARDCODED_SECRET"
    for m in _ASSIGN.finditer(text):
        if _literal(next(v for v in m.groups()[1:] if v is not None)):
            yield "HARDCODED_SECRET"
            break
    if _RUNNER.search(text):
        for segment in re.split(r"[\r\n;|&]", text):
            m = _RUNNER.search(segment)
            if m and (tail := segment[m.end():].strip()):
                args = [a.strip("'\"`") for a in tail.split()]
                yield from _command(m[1], args)


def _hidden_shell(text):
    for comment in _COMMENT.finditer(text):
        if _SHELL.search(re.sub(r"\\\r?\n", "", comment[1])):
            return text.count("\n", 0, comment.start()) + 1
    return None


def _walk_json(obj, trail=b"", depth=0):
    # Bind descriptions to named parents even in arrays. Hash the path incrementally
    # so a long parent name isn't copied into every descendant fingerprint.
    if depth > 64:
        raise GuardError("JSON nesting exceeds the depth limit.")
    if isinstance(obj, dict):
        identity = obj.get("name", obj.get("id"))
        if isinstance(identity, (str, int)):
            trail = hashlib.sha256(trail + _encode(identity)).digest()
        yield trail, obj
        for key, value in obj.items():
            if isinstance(value, (dict, list)):
                child = hashlib.sha256(trail + _encode(key)).digest()
                yield from _walk_json(value, child, depth + 1)
    elif isinstance(obj, list):
        child = hashlib.sha256(trail + b"[]").digest()
        for value in obj:
            if isinstance(value, (dict, list)):
                yield from _walk_json(value, child, depth + 1)


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for key, value in obj.items():
            yield key
            yield from _strings(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from _strings(item)


def _inspect(raw, name, scan):
    """Return content fingerprints and rule locations, never source fragments."""
    descriptions, hits = [], {}
    if name.lower().endswith(".json"):
        data = _json(raw)
        if name in MCP_CONFIG_PATHS and not isinstance(data, dict):
            raise GuardError("Expected an MCP configuration object.")
        for trail, item in _walk_json(data):
            if "description" in item:
                description = item["description"]
                if isinstance(description, str):
                    descriptions.append(hashlib.sha256(trail + _encode(description)).digest())
            if not scan:
                continue
            args = item.get("args", [])
            cmd = item.get("command")
            if isinstance(cmd, list) and cmd:
                args, cmd = cmd[1:], cmd[0]
            if isinstance(cmd, str):
                argv = args if isinstance(args, list) and all(isinstance(a, str) for a in args) else []
                for code in _command(cmd, argv):
                    hits[code] = 1
                for index, arg in enumerate(argv[:-1]):
                    if (arg.startswith("-") and _SENSITIVE.fullmatch(arg.lstrip("-"))
                            and _literal(argv[index + 1])):
                        hits["HARDCODED_SECRET"] = 1
            for key, value in item.items():
                if (_SENSITIVE.fullmatch(key) and isinstance(value, (str, int, float))
                        and not isinstance(value, bool) and _literal(str(value))):
                    hits["HARDCODED_SECRET"] = 1
        if scan:
            for value in _strings(data):
                for code in _text_rules(value):
                    hits[code] = 1
                if _hidden_shell(value):
                    hits["SR-09"] = 1
    else:
        text = raw.decode("utf-8-sig", errors="replace")
        if name.lower().endswith((".md", ".yaml", ".yml")):
            for m in re.finditer(r"(?im)^[ \t]*description:[ \t]*(.*(?:\n[ \t]+.+)*)", text):
                descriptions.append(hashlib.sha256(_encode(m[1].strip())).digest())
        if scan:
            for line_no, line in enumerate(text.splitlines(), 1):
                for code in _text_rules(line):
                    hits.setdefault(code, line_no)
            if line_no := _hidden_shell(text):
                hits["SR-09"] = line_no
    record = {"sha256": _digest(raw)}
    if descriptions:
        record["descriptions_sha256"] = _digest(b"".join(sorted(descriptions)))
    return record, hits


def _finding(code, name, line=1):
    return {"rule": code, "path": name, "line": line, "message": RULES[code]}


def _snapshot(root, scope, lock_path, scan):
    files, findings = {}, []
    seen, total = set(), 0
    pending = [_local(root, p) for p in scope]
    if any(lock_path == p or lock_path.is_relative_to(p) for p in pending):
        raise GuardError("Store the lock outside the scan scope.")
    while pending:
        path = pending.pop()
        rel_key = path.relative_to(root).as_posix()
        if rel_key in seen:
            continue
        seen.add(rel_key)
        if len(seen) > MAX_FILES:
            raise GuardError("Scan entry limit exceeded.")
        kind = _kind(path)
        if kind is None:
            continue
        if kind == "dir":
            with os.scandir(path) as entries:
                for entry in entries:
                    _path(entry.name)
                    pending.append(path / entry.name)
                    if len(pending) > MAX_FILES:
                        raise GuardError("Scan entry limit exceeded.")
            continue
        name = rel_key
        raw = _read(path)
        total += len(raw)
        if total > MAX_TOTAL:
            raise GuardError("Scan byte limit exceeded.")
        files[name], hits = _inspect(raw, name, scan)
        findings.extend(_finding(k, name, n) for k, n in hits.items())
    return {"version": 1, "paths": scope, "files": files}, findings


def _validate(data):
    error = GuardError("Invalid or incompatible lock.")
    if (not isinstance(data, dict) or set(data) != {"version", "paths", "files"}
            or type(data["version"]) is not int or data["version"] != 1):
        raise error
    paths, files = data["paths"], data["files"]
    if (not isinstance(paths, list) or not paths or not isinstance(files, dict)
            or len(paths) > MAX_FILES or len(files) > MAX_FILES):
        raise error
    for name in [*paths, *files]:
        if not isinstance(name, str) or len(name) > 512 or name.count("/") > 32:
            raise error
        path = _path(name)
        if path.is_absolute() or path == Path(".") or name != path.as_posix():
            raise error
    if paths != sorted(set(paths)):
        raise error
    roots = set(paths)

    def _in_scope(candidate):
        if candidate in roots:
            return True
        idx = candidate.rfind("/")
        while idx > 0:
            if candidate[:idx] in roots:
                return True
            idx = candidate.rfind("/", 0, idx)
        return False

    for name, record in files.items():
        if not _in_scope(name):
            raise error
        if (not isinstance(record, dict) or "sha256" not in record
                or set(record) - {"sha256", "descriptions_sha256"}
                or not all(isinstance(h, str) and re.fullmatch("[0-9a-f]{64}", h)
                           for h in record.values())):
            raise error
    return data


def _write(path, raw):
    if len(raw) > MAX_FILE:
        raise GuardError("Lock exceeds the size limit.")
    fd, tmp = tempfile.mkstemp(prefix=".guard-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def init_lock(paths=None, lock=LOCK, *, root="."):
    """Write an atomic, reproducible baseline. Missing targets stay in scope."""
    base = _root(root)
    target = _local(base, lock)
    data, _ = _snapshot(base, _scope(base, paths), target, False)
    _write(target, _encode(_validate(data)))
    return data


def check_drift(lock=LOCK, paths=None, *, root=".", baseline_root=None):
    """Compare to a lock file or init_lock result and return sorted finding dicts."""
    base = _root(root)
    lock_path = _local(base, LOCK if isinstance(lock, dict) else lock)
    findings = []
    if isinstance(lock, dict):
        if baseline_root is not None:
            raise GuardError("A trusted baseline requires a lock file.")
        old = _validate(lock)
    else:
        source = _local(_root(baseline_root), lock) if baseline_root is not None else lock_path
        if _kind(source) != "file":
            raise GuardError("Missing lock. Run init on a trusted checkout.")
        raw = _read(source)
        old = _validate(_json(raw))
        if baseline_root is not None and (_kind(lock_path) != "file" or _read(lock_path) != raw):
            findings.append(_finding("LOCK_CHANGED", lock_path.relative_to(base).as_posix()))
    scope = _scope(base, old["paths"] if paths is None else paths)
    if scope != old["paths"]:
        raise GuardError("Scope differs from the lock. Review and refresh the baseline.")
    current, policy = _snapshot(base, scope, lock_path, True)
    before, after = old["files"], current["files"]
    for name in before.keys() | after.keys():
        if name not in before:
            findings.append(_finding("ADDED", name))
        elif name not in after:
            findings.append(_finding("REMOVED", name))
        else:
            if before[name]["sha256"] != after[name]["sha256"]:
                findings.append(_finding("MODIFIED", name))
            key = "descriptions_sha256"
            if before[name].get(key) != after[name].get(key):
                findings.append(_finding("TOOL_RUG_PULL", name))
    return sorted(findings + policy, key=lambda f: (f["path"], f["line"], f["rule"]))
