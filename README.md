# mcp-guard-action

Offline drift checks for MCP configurations and AI skills. Python 3.11+ · standard library only at runtime · MIT.

[English](#english) · [한국어](#한국어)

## English

### Start with a trusted checkout

Unpack the project at the repository root, preserving the hidden `.github` directory. Review the files in scope before creating the first lock. Run these commands from the root.

```sh
python -m mcp_guard_action init
python -m mcp_guard_action check --lock mcp.lock.json --format text
python -m unittest -v tests.test_monitor
```

Review and commit `mcp.lock.json` together with the code and workflow. An empty repository produces a valid empty snapshot. Check the file count before committing. Missing default targets stay in scope so a later installation shows up as `ADDED`.

For a separate project, run `python -m mcp_guard_action init --root /path/to/repo` from the trusted source tree. Use the same `--root` on `check`. Optional installation with `python -m pip install .` provides `mcp-guard-action`. Packaging uses setuptools. Running directly needs no install.

### What the lock records

The default scope is `.mcp.json`, `.vscode/mcp.json`, `mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json` and all regular files recursively under `skills/`, including hidden files. Each of the five configuration files must contain a JSON object. Use `init mcp.json skills other/tools.json` to **replace** this scope. A single `.` selects the defaults. `check` inherits the saved scope and rejects an explicitly different one. Paths and the lock are relative to the specified root. Keep the lock outside watched directories.

**Upgrading to 1.1:** Existing locks retain their saved paths. To expand the old four-path default, run `python -m mcp_guard_action init` on a trusted checkout. For a custom scope, pass the full list of paths you want to keep, including any new ones. Review the paths and hashes in the diff. Expect `LOCK_CHANGED` when comparing the refreshed lock with the previous baseline.

`init` atomically replaces the lock with sorted paths, raw-byte SHA-256 hashes and optional description fingerprints. There are no timestamps, tool names or config values in the lock. Keep credentials out of filenames because paths are visible in the lock and reports. `check` leaves the lock untouched and runs policy checks even on unchanged files.

| Exit | Meaning |
| --- | --- |
| `0` | Baseline written, or check found no issues |
| `1` | At least one change or policy finding |
| `2` | Invalid arguments, unsafe path, bad JSON, missing or invalid lock, I/O or limit error |

| Rule | Review |
| --- | --- |
| `ADDED`, `REMOVED`, `MODIFIED` | Review file changes, including whitespace, line endings and binary changes. |
| `TOOL_RUG_PULL` | A description was added, removed, reassigned or edited in a tracked file. Inspect the new instructions. Reordering named tools alone keeps this fingerprint stable. |
| `UNPINNED_NPX`, `UNPINNED_UVX` | Prefer exact releases such as `@scope/tool@1.2.3` for npx and `tool@1.2.3` or `--from tool==1.2.3` for uvx. |
| `PLAINTEXT_HTTP`, `IMDS` | Review remote or ambiguous HTTP URLs and cloud metadata references. The HTTP rule exempts unambiguous localhost and literal loopback IPs. HTTPS can still trigger `IMDS`. |
| `HARDCODED_SECRET` | Review credential-like fields, headers, command flags, URL passwords and common token shapes. Replace exposed credentials and rotate them. Recognized references such as `${TOKEN}` are allowed. |
| `SR-09` | Inspect HTML comments containing a base64 decode pipe to a shell, IFS or eval. |
| `LOCK_CHANGED` | With `--baseline-root`, the candidate lock differs byte-for-byte from the trusted copy or is missing. |

`IMDS` checks URLs and plain text offline, without DNS lookups. It matches `metadata.google.internal` and `metadata.goog` exactly, ignoring case and a trailing dot, plus `169.254.169.254`, `169.254.170.2`, `100.100.100.200` and `fd00:ec2::254`. It recognizes IPv4-mapped IPv6, IPv6 zone IDs and decimal, hexadecimal and octal IPv4 forms.

### Reports and Python API

```sh
python -m mcp_guard_action check --format gha
python -m mcp_guard_action check --format json --webhook-dry-run > findings.json 2> previews.json
python -m mcp_guard_action check --format sarif > guard.sarif
```

Each check writes one report to stdout. The dry run writes one JSON object to stderr with `discord.content` and `slack.text`, containing rule IDs and counts only. No URLs or credentials are needed and no webhook is sent. On exit 2, stderr contains an error instead. Keep output files outside the monitored tree. Exit 1 still produces a complete report.

```python
from mcp_guard_action import init_lock, check_drift

# Once, after review
init_lock(["mcp.json", "skills"], root=".")
# On subsequent runs
for finding in check_drift("mcp.lock.json", ["mcp.json", "skills"]):
    print(finding["rule"], finding["path"], finding["line"])
```

`init_lock(paths=None, lock="mcp.lock.json", *, root=".")` returns the saved dictionary. `check_drift(lock="mcp.lock.json", paths=None, *, root=".", baseline_root=None)` accepts a lock filename or dictionary and returns sorted dictionaries with `rule`, `path`, `line` and `message`. Handle `GuardError` and filesystem errors in callers. The CLI uses fixed error messages.

### GitHub Actions and review

Bootstrap the scanner, `action.yml` and reviewed lock on the base branch before enabling the workflow. The sample uses a Linux runner with Bash and Python 3.11+, read-only contents permission and pinned checkout actions. No pip step is needed. The composite inputs are `directory`, `lock`, `baseline-directory`, `format` and `webhook-dry-run`.

On pull requests, the sample loads the action and lock from the base SHA in `guard/` and scans the proposed merge in `candidate/`. A simultaneous lock rewrite still triggers a finding. Pushes to `main` and manual runs compare against the triggering commit’s own lock. Protect the workflow, action code and lock with review rules. A changed workflow or direct push can alter what runs.

For intentional changes, review the diff and policy findings first. Run `init` again with the same scope on a trusted checkout, inspect the lock diff, run `check` and commit both changes. A PR that changes monitored files will still report drift against the old base. Use a maintainer-approved baseline update process if this is a required check. The next run on the updated base checks the new lock. Never auto-refresh the baseline in the scan job.

### Boundaries

- Static inspection only. No network requests, package downloads, command execution, MCP connections or runtime tool discovery. Pin checks cover common invocations. They do not verify package provenance.
- Each rule is reported once per file. File changes and decoded JSON use line 1. Text rules use the first matching line or opening comment. Description checks cover JSON string fields named `description` and simple Markdown/YAML `description:` blocks. Other changes still affect the file hash.
- This is heuristic scanning. Examples in documentation may trigger findings. Dynamic expressions, unusual syntax and non-UTF-8 text can evade recognition. JSON must be valid UTF-8 with unique keys. Non-JSON files are hashed as bytes and inspected as UTF-8 with replacement.
- Use a stable checkout with no concurrent writers. Symlinks, reparse points, parent traversal, special files and ambiguous names are rejected. Limits are 8 MiB per file or lock, 64 MiB total input, 5,000 scan entries including directories and missing roots, and 64 nested JSON container levels below the root.
- SHA-256 detects changes relative to a trusted lock. Protect the baseline separately. Never commit secrets. See [GitHub workflow security](https://docs.github.com/en/actions/reference/security/secure-use) and the [SARIF 2.1.0 schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json).

## 한국어

### 처음 실행하기

Python 3.11 이상에서 표준 라이브러리만으로 실행합니다. 숨김 폴더 `.github`를 포함해 저장소 최상단에 압축을 풉니다. 검사할 파일을 직접 검토한 뒤 아래 명령으로 기준 파일을 만들고 검사합니다.

```sh
python -m mcp_guard_action init
python -m mcp_guard_action check --lock mcp.lock.json --format text
python -m unittest -v tests.test_monitor
```

저장소를 분리해 두었다면 신뢰하는 도구 폴더에서 두 명령에 같은 `--root 대상폴더`를 지정합니다. 설치 없이 실행할 수 있습니다. `python -m pip install .`로 설치하면 `mcp-guard-action` 명령도 사용할 수 있습니다.

기본 검사 대상은 `.mcp.json`, `.vscode/mcp.json`, `mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`과 `skills/` 아래의 모든 일반 파일입니다. 숨김 파일도 포함합니다. 다섯 설정 파일의 최상위 값은 JSON 객체여야 합니다. 대상이 비어 있어도 기준 파일이 만들어지므로 처음에는 파일 수를 확인하세요. 나중에 새 파일이 생기면 추가로 기록됩니다.

**1.1로 업그레이드할 때:** 기존 기준 파일의 검사 범위는 그대로 유지됩니다. 이전 기본 경로 4개를 새 기본 범위로 넓히려면 신뢰할 수 있는 체크아웃에서 `python -m mcp_guard_action init`을 실행하세요. 경로를 직접 지정했다면 유지할 경로와 새 경로를 모두 `init`에 전달하세요. 변경 내역에서 경로와 해시를 검토하세요. 갱신한 기준 파일을 이전 파일과 비교하면 `LOCK_CHANGED`가 표시됩니다.

`init mcp.json skills other/tools.json`처럼 경로를 직접 지정하면 기본 목록을 교체합니다. `check`는 저장된 목록을 사용합니다. 기준 파일은 검사 폴더 밖에 두세요. `init`은 상대 경로, 파일의 SHA-256 해시와 설명문 지문을 정렬해 `mcp.lock.json`에 저장합니다. 검사 결과와 기준 파일에는 경로가 들어가므로 파일명에 인증 정보를 넣지 마세요.

| 종료 코드 | 의미 |
| --- | --- |
| `0` | 기준 파일 작성 성공 또는 검사 결과 이상 없음 |
| `1` | 파일 변경이나 정책 위반을 한 건 이상 발견 |
| `2` | 인수 오류, 안전하지 않은 경로, 잘못된 JSON, 기준 파일 누락·손상, 읽기·쓰기 오류 또는 검사 한도 초과 |

### 검사 결과 읽기

- `ADDED`, `REMOVED`, `MODIFIED`는 파일 추가·삭제·변경을 뜻합니다. 줄바꿈이나 공백만 달라도 해시가 달라집니다.
- `TOOL_RUG_PULL`이 나오면 도구 설명이나 지시문이 어떻게 바뀌었는지 확인하세요. JSON의 문자열 `description`과 Markdown·YAML의 간단한 `description:` 블록을 비교합니다.
- `UNPINNED_NPX`와 `UNPINNED_UVX`는 버전이 고정되지 않은 실행 명령을 표시합니다. npx는 `@scope/tool@1.2.3`, uvx는 `tool@1.2.3` 또는 `--from tool==1.2.3`처럼 정확한 버전을 지정하세요.
- `PLAINTEXT_HTTP`는 외부 주소나 호스트가 불분명한 HTTP URL을 표시합니다. HTTPS에서도 `IMDS`는 나올 수 있습니다.
- `IMDS`는 DNS 조회 없이 URL과 일반 텍스트에서 `metadata.google.internal`, `metadata.goog`와 정확히 일치하는 호스트를 찾습니다. 대소문자와 끝의 점은 무시합니다. IP 주소는 `169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`를 검사합니다. IPv4 매핑 IPv6, 영역 ID가 붙은 IPv6, 10진수·16진수·8진수 IPv4 표기도 인식합니다.
- `HARDCODED_SECRET`은 인증 정보로 보이는 값을 발견했다는 뜻입니다. 설정에서 제거하고 노출된 키를 교체하세요. `${TOKEN}` 같은 변수 참조는 허용합니다.
- `SR-09`는 HTML 주석 안에서 base64 디코딩 결과를 셸로 넘기는 구문, IFS 또는 eval을 발견했을 때 표시합니다.
- `LOCK_CHANGED`는 별도 기준 폴더와 비교할 때 검사 대상의 기준 파일이 다르거나 사라진 경우입니다.

변경되지 않은 파일도 정책 검사를 받습니다. `init`을 다시 실행해도 정책 위반은 계속 표시됩니다. 같은 파일에서 같은 규칙은 한 번만 보고합니다. 파일 변경과 JSON 검사는 1행을, 일반 텍스트는 첫 일치 행 또는 주석 시작 행을 가리킵니다.

### 보고서와 자동 검사

```sh
python -m mcp_guard_action check --format gha
python -m mcp_guard_action check --format json --webhook-dry-run > findings.json 2> previews.json
python -m mcp_guard_action check --format sarif > guard.sarif
```

`text`, `json`, `gha`, `sarif` 보고서는 표준 출력으로 나옵니다. `--webhook-dry-run`은 규칙명과 건수만 담은 Discord·Slack용 JSON 미리보기를 표준 오류로 출력합니다. 외부로 전송하지 않습니다. 종료 코드가 2이면 미리보기 대신 오류가 출력됩니다. 보고서는 검사 범위 밖에 저장하세요.

GitHub Actions를 켜기 전에 기준 브랜치에 검사 코드, `action.yml`과 검토한 `mcp.lock.json`을 먼저 올리세요. 예제 워크플로는 PR에서 기준 커밋의 검사기와 기준 파일을 `guard/`에 두고 `candidate/`의 병합 예정 내용을 검사합니다. PR에서 기준 파일까지 함께 바꿔도 기존 기준과의 차이를 보고합니다. `main` 푸시 및 수동 실행은 해당 커밋의 기준 파일과 비교합니다. 워크플로와 기준 파일 변경에는 검토 절차를 두세요.

의도한 변경이면 원본 차이와 정책 위반을 검토한 다음 신뢰할 수 있는 환경에서 같은 경로로 `init`을 실행합니다. 기준 파일의 차이를 확인하고 `check`를 통과한 뒤 함께 커밋하세요. 기존 기준과 비교하는 PR 검사는 계속 변경을 보고하므로 필수 검사로 운영할 경우 관리자가 승인하는 기준 갱신 절차를 마련하세요. 검사 작업에서 기준을 자동 갱신하면 안 됩니다.

### 적용 범위와 한계

실행 중인 MCP 서버에는 연결하지 않으며 검사 대상의 코드를 실행하지 않습니다. 문서 예시는 오탐이 생길 수 있고 동적으로 조합한 명령이나 비표준 인코딩은 놓칠 수 있습니다. SHA-256 비교에는 신뢰할 수 있는 기준 파일이 필요합니다.

검사 중 다른 프로세스가 파일을 바꾸지 않는 환경에서 사용하세요. 심볼릭 링크, 재분석 지점, 상위 경로 `..`, 특수 파일, 모호한 경로를 거부합니다. JSON은 중복 키 없는 UTF-8이어야 합니다. 파일과 기준 파일은 각각 최대 8 MiB, 전체 입력은 64 MiB, 디렉터리와 누락된 시작 경로를 포함한 검사 항목은 5,000개, JSON 중첩은 루트 아래 64단계까지 허용합니다.

[MIT License](LICENSE) · Copyright (c) 2026 Dohyeon Kim / AIOADAA
