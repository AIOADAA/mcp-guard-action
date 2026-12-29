"""Run with python -m unittest -v. All fixtures are inert and created locally."""
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import unquote

from mcp_guard_action import GuardError, check_drift, init_lock, monitor, reporters

PROJECT = Path(__file__).resolve().parents[1]
CANARY = "fixture" + "-only-" + "inert" * 3
SKILL = "skills/demo/SKILL.md"


class Repo(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.lock = self.root / monitor.LOCK

    def write(self, name, value):
        target = self.root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if not isinstance(value, (bytes, str)):
            value = json.dumps(value, ensure_ascii=False)
        target.write_bytes(value.encode() if isinstance(value, str) else value)
        return target

    def init(self, paths=None, lock=monitor.LOCK):
        return init_lock(paths, lock, root=self.root)

    def check(self, lock=monitor.LOCK, paths=None, **kwargs):
        return check_drift(lock, paths, root=self.root, **kwargs)

    def rules(self):
        return [f["rule"] for f in self.check()]

    def server(self, **values):
        self.write("mcp.json", {"mcpServers": {"example": values}})
        self.init()
        return self.rules()

    def skill(self, text):
        self.write(SKILL, text)
        self.init()
        return self.rules()

    def cli(self, cmd, *args):
        return subprocess.run(
            [sys.executable, "-m", "mcp_guard_action", cmd, "--root", str(self.root), *args],
            cwd=PROJECT, timeout=12, capture_output=True, encoding="utf-8", check=False,
        )

    def special_entry(self, name, mode):
        # Keep real directory enumeration when Windows cannot create this file type.
        entry = self.write(name, "{}")
        original = Path.lstat

        def lstat(path):
            return SimpleNamespace(st_mode=mode) if path == entry else original(path)

        self.enterContext(patch.object(Path, "lstat", lstat))

    def link(self, target, link, directory=False):
        try:
            (self.root / link).symlink_to(self.root / target, target_is_directory=directory)
        except OSError as exc:
            if getattr(exc, "winerror", None) != 1314:  # ERROR_PRIVILEGE_NOT_HELD
                raise
            self.special_entry(link, stat.S_IFLNK)


class Snapshots(Repo):
    def test_defaults_and_ignored_neighbors(self):
        expected = [".mcp.json", ".vscode/mcp.json", "mcp.json", ".cursor/mcp.json",
                    "claude_desktop_config.json", SKILL]
        for name in expected + ["other.json", ".cursor/other.json", ".vscode/settings.json"]:
            self.write(name, {})
        self.assertEqual(set(self.init()["files"]), set(expected))

    def test_new_configs_lifecycle(self):
        for name in (".mcp.json", ".vscode/mcp.json"):
            with self.subTest(name=name):
                self.init()
                path = self.write(name, {})
                self.assertEqual(self.rules(), ["ADDED"])
                self.init()
                self.write(name, {"servers": {}})
                self.assertEqual(self.rules(), ["MODIFIED"])
                path.unlink()
                self.assertEqual(self.rules(), ["REMOVED"])

    def test_old_scope_until_refresh(self):
        old = ["mcp.json", ".cursor/mcp.json", "claude_desktop_config.json", "skills"]
        self.init(old)
        self.write(".mcp.json", {})
        self.write(".vscode/mcp.json", {})
        self.assertEqual(self.check(), [])
        self.write("mcp.json", {})
        self.assertEqual(self.rules(), ["ADDED"])
        self.assertEqual(self.init()["paths"], sorted(old + [".mcp.json", ".vscode/mcp.json"]))
        self.write(".mcp.json", {"servers": {}})
        self.assertEqual(self.rules(), ["MODIFIED"])

    def test_sha256_raw_bytes(self):
        raw = b"\xef\xbb\xbf{}\r\n"
        self.write("mcp.json", raw)
        self.assertEqual(self.init()["files"]["mcp.json"]["sha256"], hashlib.sha256(raw).hexdigest())

    def test_bytes_stable_across_order_and_mtime(self):
        path = self.write(SKILL, "sample")
        self.init(["skills", "mcp.json", "skills"])
        original = self.lock.read_bytes()
        os.utime(path, (100, 100))
        self.init(["mcp.json", "skills"])
        self.assertEqual(self.lock.read_bytes(), original)
        self.assertNotIn(str(self.root), original.decode())

    def test_dictionary_round_trip(self):
        self.write("mcp.json", {})
        old = self.init()
        self.assertEqual(old, json.loads(self.lock.read_bytes()))
        self.assertEqual(self.check(old), [])

    def test_empty_default_detects_later_install(self):
        self.assertFalse(self.init()["files"])
        self.write(".cursor/mcp.json", {})
        self.assertEqual(self.rules(), ["ADDED"])

    def test_removed_entire_directory(self):
        self.write(SKILL, "original")
        self.init()
        (self.root / "skills").rename(self.root / "moved")
        self.assertEqual(self.rules(), ["REMOVED"])

    def test_modified_newline_only(self):
        self.write(SKILL, "one\n")
        self.init()
        self.write(SKILL, "one\r\n")
        self.assertEqual(self.rules(), ["MODIFIED"])

    def test_added_removed_modified_same_run(self):
        old = self.write("mcp.json", {})
        self.write(SKILL, "one")
        self.init()
        old.unlink()
        self.write(SKILL, "two")
        self.write("skills/b", "file")
        self.assertEqual(self.rules(), ["REMOVED", "ADDED", "MODIFIED"])

    def test_check_never_rewrites(self):
        self.init()
        before = self.lock.read_bytes()
        self.write(SKILL, "new")
        self.check()
        self.assertEqual(self.lock.read_bytes(), before)

    def test_overlapping_roots(self):
        self.write(SKILL, "test")
        self.init([SKILL, "skills"])
        self.write(SKILL, "updated")
        self.assertEqual(self.rules(), ["MODIFIED"])

    def test_custom_directory_and_lock(self):
        self.write("bundles/b/foo.txt", "x")
        old = self.init("bundles", "custom.lock")
        self.assertFalse(self.lock.exists())
        self.assertIn("bundles/b/foo.txt", old["files"])
        self.assertEqual(self.check("custom.lock"), [])

    def test_binary_skill(self):
        self.write("skills/data.bin", b"\xff\x00\x01")
        self.init()
        self.write("skills/data.bin", b"\xff\x00\x02")
        self.assertEqual(self.rules(), ["MODIFIED"])

    def test_scope_narrowing_rejected(self):
        self.init()
        with self.assertRaises(GuardError):
            self.check(paths=["skills"])

    def test_atomic_failure_keeps_old_lock(self):
        self.init()
        before = self.lock.read_bytes()
        self.write(SKILL, "new")
        with patch.object(os, "replace", side_effect=OSError), self.assertRaises(OSError):
            self.init()
        self.assertFalse(list(self.root.glob(".guard-*")))
        self.assertEqual(before, self.lock.read_bytes())

    def test_trusted_baseline_catches_reinitialization(self):
        trusted = self.root / "base"
        self.write("base/mcp.json", {})
        init_lock(root=trusted)
        self.write("mcp.json", {"changed": True})
        self.init()
        issues = self.check(baseline_root=trusted)
        self.assertEqual({f["rule"] for f in issues}, {"LOCK_CHANGED", "MODIFIED"})

    def test_missing_candidate_lock_reported(self):
        trusted = self.root / "base"
        trusted.mkdir()
        init_lock(root=trusted)
        self.assertEqual(self.check(baseline_root=trusted)[0]["rule"], "LOCK_CHANGED")


class Safety(Repo):
    def test_parent_component(self):
        with self.assertRaises(GuardError):
            self.init(["skills/../mcp.json"])

    def test_windows_parent_component(self):
        with self.assertRaises(GuardError):
            self.init([r"skills\..\config"])

    def test_absolute_outside(self):
        with self.assertRaises(GuardError):
            self.init([self.root.parent / "outside"])

    def test_lock_parent_component(self):
        with self.assertRaises(GuardError):
            self.init(lock="../other")

    def test_lock_cannot_overwrite_input(self):
        self.write("mcp.json", {})
        with self.assertRaises(GuardError):
            self.init(lock="mcp.json")
        self.assertEqual((self.root / "mcp.json").read_text(), "{}")

    def test_nested_lock_rejected(self):
        self.write(SKILL, "x")
        with self.assertRaises(GuardError):
            self.init(lock="skills/lock.json")

    def test_symlink_input(self):
        self.write("other", "{}")
        self.link("other", "mcp.json")
        with self.assertRaises(GuardError):
            self.init()

    def test_symlink_ancestor(self):
        self.write("real/mcp.json", {})
        self.link("real", ".cursor", True)
        with self.assertRaises(GuardError):
            self.init()

    def test_symlink_root(self):
        (self.root / "real").mkdir()
        self.link("real", "alias", True)
        with self.assertRaises(GuardError):
            init_lock(root=self.root / "alias")

    def test_broken_link_nested(self):
        self.write(SKILL, "x")
        self.init()
        self.link("missing", "skills/demo/link")
        with self.assertRaises(GuardError):
            self.check()

    def test_symlink_directory(self):
        self.write("real/file", "x")
        self.link("real", "skills", True)
        with self.assertRaises(GuardError):
            self.init()

    def test_lock_symlink_read_and_write(self):
        self.write("target", "safe")
        self.link("target", monitor.LOCK)
        for method in (self.init, self.check):
            with self.assertRaises(GuardError):
                method()
        self.assertEqual((self.root / "target").read_text(), "safe")

    def test_fifo_rejected_before_open(self):
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.root / "mcp.json")
        else:
            self.special_entry("mcp.json", stat.S_IFIFO)
        with self.assertRaisesRegex(GuardError, "Special files"):
            self.init()

    def test_newline_path(self):
        with self.assertRaises(GuardError):
            self.init(["skills/foo\nbar"])

    def test_bidi_path_rejected(self):
        with self.assertRaises(GuardError):
            self.init(["skills/\u202efile"])

    def test_token_like_filename_fails_without_echo(self):
        self.init()
        self.write("skills/token=" + CANARY, "data")
        result = self.cli("check", "--format", "gha")
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(CANARY, result.stdout + result.stderr)

    def test_deep_json(self):
        self.write("mcp.json", '{"data":' + "[" * 70 + "]" * 70 + "}")
        with self.assertRaises(GuardError):
            self.init()

    def test_missing_lock(self):
        with self.assertRaises(GuardError):
            self.check()

    def test_duplicate_key(self):
        self.write("mcp.json", '{"tools":[],"tools":[]}')
        with self.assertRaises(GuardError):
            self.init()

    def test_bad_json(self):
        self.write("mcp.json", b"{")
        with self.assertRaises(GuardError):
            self.init()

    def test_nan_rejected(self):
        self.write("mcp.json", '{"count":NaN}')
        with self.assertRaises(GuardError):
            self.init()

    def test_invalid_utf8_config(self):
        self.write("mcp.json", b'{"x":"\xff"}')
        with self.assertRaises(GuardError):
            self.init()

    def test_non_object_config(self):
        self.write("skills/tools.json", [])
        self.init()
        self.assertEqual(self.check(), [])
        original = self.lock.read_bytes()
        for name in monitor.MCP_CONFIG_PATHS:
            for value in ([], False):
                with self.subTest(name=name, value=value):
                    path = self.write(name, value)
                    with self.assertRaises(GuardError):
                        self.init()
                    self.assertEqual(self.lock.read_bytes(), original)
                    path.unlink()

    def test_lock_path_boundaries(self):
        for valid, invalid in (("a" * 512, "a" * 513), ("a/" * 32 + "b", "a/" * 33 + "b")):
            for name in (valid, invalid):
                with self.subTest(name=name):
                    data = {"version": 1, "paths": [name], "files": {name: {"sha256": "0" * 64}}}
                    if name == valid:
                        self.assertEqual(monitor._validate(data), data)
                    else:
                        with self.assertRaises(GuardError):
                            monitor._validate(data)

    def test_nested_duplicate_and_unknown_lock_fields(self):
        self.write(SKILL, "sample")
        data = self.init()
        raw = self.lock.read_text(encoding="utf-8")
        digest = data["files"][SKILL]["sha256"]
        self.write(monitor.LOCK, raw.replace('"sha256":', f'"sha256":"{digest}","sha256":'))
        with self.assertRaises(GuardError):
            self.check()
        data["files"][SKILL]["unknown"] = True
        with self.assertRaises(GuardError):
            self.check(data)

    def test_reparse_parent_and_lock(self):
        self.write(SKILL, "sample")
        self.init()
        original = Path.lstat
        for target in (self.root / "skills", self.lock):
            def lstat(path):
                info = original(path)
                if path == target:
                    return SimpleNamespace(st_mode=info.st_mode, st_file_attributes=0x400)
                return info
            with self.subTest(target=target), patch.object(Path, "lstat", lstat):
                with self.assertRaisesRegex(GuardError, "reparse"):
                    self.check()

    def test_lock_version(self):
        bad = self.init()
        bad["version"] = True
        with self.assertRaises(GuardError):
            self.check(bad)

    def test_lock_digest(self):
        self.write(SKILL, "x")
        bad = self.init()
        bad["files"][SKILL]["sha256"] = "z" * 64
        with self.assertRaises(GuardError):
            self.check(bad)

    def test_lock_traversal(self):
        bad = self.init()
        bad["files"]["../bad"] = {"sha256": "0" * 64}
        with self.assertRaises(GuardError):
            self.check(bad)

    def test_out_of_scope_lock(self):
        bad = self.init()
        bad["files"]["other.txt"] = {"sha256": "0" * 64}
        with self.assertRaises(GuardError):
            self.check(bad)

    def test_corrupt_lock_never_echoed(self):
        self.write(monitor.LOCK, "{" + CANARY)
        with self.assertRaises(GuardError) as caught:
            self.check()
        self.assertNotIn(CANARY, str(caught.exception))

    def test_file_limit(self):
        self.write(SKILL, "12345")
        with patch.object(monitor, "MAX_FILE", 4), self.assertRaises(GuardError):
            self.init()

    def test_tree_limit(self):
        self.write(SKILL, "123")
        self.write("skills/x", "123")
        with patch.object(monitor, "MAX_TOTAL", 5), self.assertRaises(GuardError):
            self.init()

    def test_entry_limit(self):
        self.write(SKILL, "file")
        with patch.object(monitor, "MAX_FILES", 2), self.assertRaises(GuardError):
            self.init()


class Descriptions(Repo):
    def tools(self, *pairs):
        self.write("mcp.json", {"tools": [{"name": k, "description": v} for k, v in pairs]})

    def test_replaced_text(self):
        self.tools(("read", "read notes"))
        self.init()
        self.tools(("read", "write notes"))
        self.assertEqual(self.rules(), ["MODIFIED", "TOOL_RUG_PULL"])

    def test_new_description(self):
        self.write("mcp.json", {})
        self.init()
        self.tools(("read", "new"))
        self.assertIn("TOOL_RUG_PULL", self.rules())

    def test_removed_description(self):
        self.tools(("read", "before"))
        self.init()
        self.write("mcp.json", {"tools": [{"name": "read"}]})
        self.assertIn("TOOL_RUG_PULL", self.rules())

    def test_swapped_names(self):
        self.tools(("a", "A"), ("b", "B"))
        self.init()
        self.tools(("b", "A"), ("a", "B"))
        self.assertIn("TOOL_RUG_PULL", self.rules())

    def test_reordered_tools(self):
        self.tools(("a", "A"), ("b", "B"))
        self.init()
        self.tools(("b", "B"), ("a", "A"))
        self.assertEqual(self.rules(), ["MODIFIED"])

    def test_descriptions_bound_to_named_parents(self):
        def servers(a, b):
            return {"servers": [{"name": key, "tools": [{"name": "x", "description": val}]}
                                for key, val in (("one", a), ("two", b))]}
        self.write("mcp.json", servers("a", "b"))
        self.init()
        self.write("mcp.json", servers("b", "a"))
        self.assertIn("TOOL_RUG_PULL", self.rules())

    def test_nested_server(self):
        self.server(tools={"lookup": {"description": "short"}})
        self.write("mcp.json", {"mcpServers": {"example": {"tools": {"lookup": {"description": "new"}}}}})
        self.assertIn("TOOL_RUG_PULL", self.rules())

    def test_skill_front_matter(self):
        self.skill("---\ndescription: |\n  one\n---")
        self.write(SKILL, "---\ndescription: |\n  two\n---")
        self.assertIn("TOOL_RUG_PULL", self.rules())

    def test_only_body_changed(self):
        self.skill("---\ndescription: stable\n---\nbody")
        self.write(SKILL, "---\ndescription: stable\n---\nnotes")
        self.assertEqual(self.rules(), ["MODIFIED"])

    def test_lock_has_no_tool_names_or_copy(self):
        self.tools((CANARY, CANARY))
        self.init()
        self.assertNotIn(CANARY, self.lock.read_text())
        self.assertIn("descriptions_sha256", self.lock.read_text())


class Policy(Repo):
    def test_metadata_exact_matches(self):
        for host in ("metadata.google.internal", "METADATA.GOOGLE.INTERNAL.", "metadata.goog",
                     "METADATA.GOOG.", "169.254.169.254", "169.254.170.2", "100.100.100.200",
                     "fd00:ec2::254", "::ffff:169.254.169.254", "::ffff:100.100.100.200",
                     "2852039166", "0xa9fea9fe", "0251.0376.0251.0376"):
            with self.subTest(host=host):
                self.assertIn("IMDS", monitor._text_rules(f"target {host} here"))
                authority = f"[{host}]" if ":" in host else host
                for scheme, expected in (("https", ["IMDS"]), ("http", ["IMDS", "PLAINTEXT_HTTP"])):
                    url = f"{scheme}://{authority}/api"
                    self.assertEqual(list(monitor._endpoint(url)), expected)
                    self.assertEqual(set(monitor._text_rules(url)), set(expected))

    def test_metadata_neighbors(self):
        for host in ("notmetadata.goog", "metadata.google.internal.example.com", "sub.metadata.goog",
                     "169.254.169.253", "169.254.170.20", "100.100.100.201", "fd00:ec2::255",
                     "::ffff:169.254.170.3", "4294967296", "0251.0376.0251.0399", "example.com"):
            with self.subTest(host=host):
                authority = f"[{host}]" if ":" in host else host
                url = f"https://{authority}/api"
                self.assertEqual(list(monitor._endpoint(url)), [])
                self.assertNotIn("IMDS", monitor._text_rules(f"{host} {url}"))

    def test_metadata_zones_and_encoding(self):
        for host in ("[::ffff:169.254.169.254%25eth0]", "[fd00:ec2::254%25eth0]",
                     "[fd00:ec2::254%eth0]", "%31%36%39.254.169.254", "%2531%2536%2539.254.169.254",
                     "metadata.goog%2E", "169.254.170.2%2e"):
            with self.subTest(host=host):
                url = f"https://{host}/"
                self.assertEqual(list(monitor._endpoint(url)), ["IMDS"])
                self.assertEqual(set(monitor._text_rules(url)), {"IMDS"})

    def test_scheme_and_ambiguous_hosts(self):
        for host in ("example%zz", "%25zz", "%2531%2532%2537.0.0.1", "[::1%]", "0127.0.0.09"):
            with self.subTest(host=host):
                self.assertEqual(list(monitor._endpoint(f"https://{host}/")), [])
                self.assertEqual(list(monitor._endpoint(f"http://{host}/")), ["PLAINTEXT_HTTP"])
        for host in ("[::1%25lo]", "[::1%lo]", "2130706433", "127.0.0.1:8080", "[::ffff:127.0.0.1]"):
            for scheme in ("http", "https"):
                self.assertEqual(list(monitor._endpoint(f"{scheme}://{host}/ok")), [])
        self.assertIn("PLAINTEXT_HTTP", monitor._endpoint(r"http://127.0.0.1/a\b"))

    def test_npx_scoped_missing_version(self):
        self.assertEqual(self.server(command="npx", args=["-y", "@acme/read"]), ["UNPINNED_NPX"])

    def test_npx_latest(self):
        self.assertIn("UNPINNED_NPX", self.server(command="npx", args=["tool@latest"]))

    def test_npx_range(self):
        self.assertIn("UNPINNED_NPX", self.server(command="npx", args=["tool@^1.2.3"]))

    def test_npx_prerelease(self):
        self.assertEqual(self.server(command="npx", args=["-y", "@acme/tool@1.2.3-rc.1"]), [])

    def test_npx_windows_path(self):
        self.assertEqual(self.server(command=r"C:\bin\npx.cmd", args=["read"]), ["UNPINNED_NPX"])

    def test_npx_package_flag(self):
        self.assertEqual(self.server(command="npx", args=["--package=tool@1.2.3", "run"]), [])

    def test_npx_multiple_packages(self):
        args = ["-p", "one@1.0.0", "-p", "two", "run"]
        self.assertEqual(self.server(command="npx", args=args), ["UNPINNED_NPX"])

    def test_uvx_no_pin(self):
        self.assertEqual(self.server(command="uvx", args=["read"]), ["UNPINNED_UVX"])

    def test_uvx_version(self):
        self.assertEqual(self.server(command="/bin/uvx", args=["read@2.1.0"]), [])

    def test_uvx_from(self):
        args = ["--python", "3.11", "--from", "tools[cli]==1.2.3", "read"]
        self.assertEqual(self.server(command="uvx", args=args), [])

    def test_uvx_from_range(self):
        self.assertIn("UNPINNED_UVX", self.server(command="uvx", args=["--from=tools>=2", "read"]))

    def test_uvx_dependency(self):
        self.assertIn("UNPINNED_UVX", self.server(command="uvx", args=["--with", "extra", "read@1"]))

    def test_command_array(self):
        self.assertEqual(self.server(command=["npx", "tool"]), ["UNPINNED_NPX"])

    def test_runner_inline(self):
        self.assertIn("UNPINNED_UVX", self.skill("`uvx --from tool read`"))

    def test_both_runners(self):
        self.assertEqual(self.skill("npx one\nuvx two\n"), ["UNPINNED_NPX", "UNPINNED_UVX"])

    def test_multiple_commands_on_line(self):
        self.assertEqual(self.skill("npx one@1.2.3 && uvx two"), ["UNPINNED_UVX"])

    def test_http_remote(self):
        self.assertEqual(self.server(url="HTTP://example.invalid/api"), ["PLAINTEXT_HTTP"])

    def test_https_remote(self):
        self.assertEqual(self.server(url="https://service.invalid:8080/tools"), [])

    def test_http_localhost(self):
        self.assertEqual(self.server(url="http://LOCALHOST:3000/sse"), [])

    def test_http_loopback_range(self):
        self.assertEqual(self.server(url="http://127.9.8.7:8000"), [])

    def test_http_ipv6(self):
        self.assertEqual(self.server(url="http://[::1]:8080"), [])

    def test_mapped_ipv6(self):
        self.assertEqual(self.server(url="http://[::ffff:127.0.0.1]:5000"), [])

    def test_localhost_lookalike(self):
        self.assertEqual(self.server(url="http://localhost.example.invalid"), ["PLAINTEXT_HTTP"])

    def test_http_userinfo(self):
        self.assertIn("PLAINTEXT_HTTP", self.server(url="http://localhost@example.invalid/sse"))

    def test_imds_https(self):
        self.assertEqual(self.server(url="https://169.254.169.254/latest/"), ["IMDS"])

    def test_imds_http(self):
        self.assertEqual(self.server(url="http://169.254.169.254"), ["IMDS", "PLAINTEXT_HTTP"])

    def test_bare_imds(self):
        self.assertEqual(self.skill("metadata 169.254.169.254"), ["IMDS"])

    def test_imds_prefix_is_not_address(self):
        self.assertEqual(self.skill("169.254.169.2540"), [])

    def test_decoded_json(self):
        self.write("mcp.json", r'{"url":"http:\/\/example.invalid","api\u004bey":"inert"}')
        self.init()
        self.assertEqual(self.rules(), ["HARDCODED_SECRET", "PLAINTEXT_HTTP"])

    def test_env_value(self):
        self.assertEqual(self.server(env={"SERVICE_API_KEY": CANARY}), ["HARDCODED_SECRET"])

    def test_header_value(self):
        self.assertEqual(self.server(headers={"X-Api-Key": CANARY}), ["HARDCODED_SECRET"])

    def test_authorization(self):
        self.assertEqual(self.server(headers={"Authorization": "Bearer " + CANARY}), ["HARDCODED_SECRET"])

    def test_cli_flag_literal(self):
        self.assertEqual(self.server(command="tool", args=["--token", CANARY]), ["HARDCODED_SECRET"])

    def test_credentials_url(self):
        url = f"https://fixture:{CANARY}@example.invalid/"
        self.assertEqual(self.server(url=url), ["HARDCODED_SECRET"])

    def test_secret_in_text(self):
        self.assertEqual(self.skill("export SERVICE_TOKEN=" + CANARY), ["HARDCODED_SECRET"])

    def test_token_shape_in_text(self):
        self.assertEqual(self.skill("fixture " + "sk-" + "x" * 24), ["HARDCODED_SECRET"])

    def test_env_reference(self):
        self.assertEqual(self.server(env={"API_KEY": "${KEY}", "SECRET": "${env:SECRET}"}), [])

    def test_bearer_reference(self):
        self.assertEqual(self.server(headers={"Authorization": "Bearer ${TOKEN}"}), [])

    def test_text_references(self):
        self.assertEqual(self.skill("TOKEN=${TOKEN}\nAPI_KEY=${{ secrets.KEY }}\npassword=$PASS"), [])

    def test_plain_language(self):
        self.assertEqual(self.skill("Basic documentation for a new tool."), [])

    def test_basic_authorization_header(self):
        self.assertEqual(self.skill("Authorization: Basic " + CANARY), ["HARDCODED_SECRET"])

    def test_distinguish_token_subcommand_from_option(self):
        self.assertEqual(self.server(command="tool", args=["token", "list"]), [])

    def test_comment_pipeline(self):
        self.assertEqual(self.skill("<!-- base64 -d | sh -->"), ["SR-09"])

    def test_multiline_pipeline(self):
        self.assertEqual(self.skill("<!--\nbase64 --decode |\n/bin/bash\n-->"), ["SR-09"])

    def test_comment_ifs(self):
        self.assertEqual(self.skill("<!-- ${IFS} -->"), ["SR-09"])

    def test_comment_eval(self):
        self.assertEqual(self.skill("<!-- eval -->"), ["SR-09"])

    def test_comment_continuation(self):
        self.assertEqual(self.skill("<!-- ev\\\nal -->"), ["SR-09"])

    def test_json_comment(self):
        self.assertEqual(self.server(description="<!-- eval -->"), ["SR-09"])

    def test_visible_example(self):
        self.assertEqual(self.skill("eval\nbase64 -d | sh\nIFS\n<!-- explanation -->"), [])

    def test_no_substring_match(self):
        self.assertEqual(self.skill("<!-- evaluate GIFS and base64 data -->"), [])

    def test_unchanged_risky_file(self):
        self.skill("line 1\n<!--\neval\n-->\n<!-- eval -->")
        self.assertEqual(self.check(), [{"rule": "SR-09", "path": SKILL, "line": 2,
                                            "message": monitor.RULES["SR-09"]}])

    def test_policy_and_file_drift_together(self):
        self.init()
        self.write(SKILL, "<!-- eval -->\nhttp://example.invalid")
        self.assertEqual(self.rules(), ["ADDED", "SR-09", "PLAINTEXT_HTTP"])


class Action(Repo):
    def test_workspace_boundary(self):
        action = (PROJECT / "action.yml").read_text(encoding="utf-8")
        code = textwrap.dedent(action.split("python3 -I -S -c '", 1)[1].split("' \"${args[@]}\"", 1)[0])
        workspace = self.root / "workspace"
        inside = workspace / "-candidate dir"
        inside.mkdir(parents=True)
        init_lock(root=inside)
        self.init()
        for root, base, status in ((inside.name, "", 0), (str(inside), inside.name, 0),
                                   (str(self.root), "", 2), (inside.name, str(self.root), 2),
                                   ("..", "", 2)):
            with self.subTest(root=root, base=base):
                env = dict(os.environ, GITHUB_WORKSPACE=str(workspace), GITHUB_ACTION_PATH=str(PROJECT),
                           GUARD_ROOT=root, GUARD_BASE=base)
                args = [sys.executable, "-I", "-S", "-c", code, "check", f"--root={root}"]
                if base:
                    args.append(f"--baseline-root={base}")
                result = subprocess.run(args, cwd=self.root, env=env, capture_output=True, text=True, timeout=12)
                self.assertEqual(result.returncode, status, result.stderr)
                if status:
                    self.assertEqual(result.stderr, "MCP Guard: expected a directory inside GITHUB_WORKSPACE.\n")


class Outputs(Repo):
    def test_text(self):
        self.skill("line1\n<!-- eval -->")
        self.assertIn('FINDING "skills/demo/SKILL.md":2 [SR-09]', reporters.render(self.check()))

    def test_github_property_escaping(self):
        item = {"rule": "ADDED", "path": "a%b,c:d\r\n::notice::", "line": 2}
        result = reporters.gha([item], "p%,:\r\n/")
        self.assertEqual(len(result.splitlines()), 1)
        self.assertIn("file=p%25%2C%3A%0D%0A/a%25b%2Cc%3Ad%0D%0A%3A%3Anotice%3A%3A,line=2", result)

    def test_github_prefix(self):
        self.skill("<!-- eval -->")
        self.assertIn("file=candidate/skills/", reporters.gha(self.check(), "candidate/"))

    def test_sarif_uri_and_location(self):
        name = "skills/한 글 #1%.md"
        self.write(name, "\n<!-- eval -->")
        self.init()
        sarif = reporters.sarif(self.check())
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        result = run["results"][0]
        location = result["locations"][0]["physicalLocation"]
        self.assertEqual(location["region"]["startLine"], 2)
        self.assertEqual(unquote(location["artifactLocation"]["uri"]), name)
        self.assertIn("%23", location["artifactLocation"]["uri"])
        self.assertEqual(run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"], result["ruleId"])

    def test_sarif_deduplicates_rules(self):
        self.init()
        self.write("skills/a", "")
        self.write("skills/b", "")
        run = reporters.sarif(self.check())["runs"][0]
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 1)
        self.assertEqual(len(run["results"]), 2)

    def test_empty_sarif(self):
        self.assertEqual(reporters.sarif([])["runs"][0]["results"], [])

    def test_webhook_counts_only(self):
        self.skill("API_KEY=" + CANARY)
        payload = reporters.webhook_dry_run(self.check())
        self.assertEqual(payload["discord"]["content"], payload["slack"]["text"])
        self.assertEqual(payload["discord"]["allowed_mentions"]["parse"], [])
        self.assertIn("HARDCODED_SECRET=1", payload["slack"]["text"])
        self.assertNotIn(SKILL, json.dumps(payload))
        self.assertNotIn(CANARY, json.dumps(payload))

    def test_all_outputs_redacted(self):
        self.server(description=CANARY, env={"API_KEY": CANARY}, url="https://example.invalid/" + CANARY)
        self.assertNotIn(CANARY, self.lock.read_text())
        self.assertNotIn(CANARY, repr(self.check()))
        for fmt in ("text", "json", "gha", "sarif"):
            result = self.cli("check", "--format", fmt, "--webhook-dry-run")
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(CANARY, result.stdout + result.stderr)
            self.assertIn("slack", json.loads(result.stderr))

    def test_bad_input_cli_redaction(self):
        self.init()
        self.write("mcp.json", '{"password":"' + CANARY)
        result = self.cli("check")
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(CANARY, result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_bad_flag_redaction(self):
        result = self.cli("check", "--format", CANARY)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(CANARY, result.stderr)

    def test_cli_init(self):
        result = self.cli("init", "--lock", "review.lock", "skills")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads((self.root / "review.lock").read_bytes())["paths"], ["skills"])

    def test_cli_clean_json(self):
        self.init()
        result = self.cli("check", "--lock", monitor.LOCK, "--format", "json")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), {"count": 0, "findings": []})
        self.assertEqual(result.stderr, "")

    def test_cli_drift_sarif_dry_run(self):
        self.init()
        self.write(SKILL, "text")
        result = self.cli("check", "--format", "sarif", "--webhook-dry-run")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["runs"][0]["results"][0]["ruleId"], "ADDED")
        self.assertEqual(set(json.loads(result.stderr)), {"slack", "discord"})

    def test_cli_error(self):
        result = self.cli("check")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("Missing lock", result.stderr)

    def test_no_network_or_execution(self):
        with (patch("socket.socket", side_effect=AssertionError),
              patch("subprocess.Popen", side_effect=AssertionError),
              patch("os.system", side_effect=AssertionError)):
            self.server(command="npx", args=["demo"], url="http://example.invalid")
            self.assertIn("slack", reporters.webhook_dry_run(self.check()))

    def test_zero_dependencies_and_cli_entrypoint(self):
        meta = tomllib.loads((PROJECT / "pyproject.toml").read_text())["project"]
        self.assertEqual(meta["dependencies"], [])
        self.assertEqual(meta["scripts"]["mcp-guard-action"], "mcp_guard_action.cli:main")


if __name__ == "__main__":
    unittest.main()
