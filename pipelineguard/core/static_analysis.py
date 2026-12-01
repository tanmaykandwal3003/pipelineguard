"""Static analysis of what an action would do - without running anything.

Two parts:
  * `CodeResolver` works out which code a tool call would execute: the call's
    own arguments, content being written, script files (`bash x.sh`,
    `python x.py`, `./run`), npm/yarn/pnpm lifecycle scripts from package.json
    (`npm test` runs `pretest`/`test`/`posttest`, `npm install` runs
    `preinstall`/`install`/`postinstall`/`prepare`...), recursively.
  * `StaticAnalyzer` scans that code with rules for secret reads, network
    exfiltration, download-and-execute, obfuscated `eval`, reverse shells,
    persistence, destructive commands, CI tampering and GitHub workflow
    injection patterns, and combines findings per file (secret read + network
    send in the same file = exfiltration).

Files are only read, never executed, and reads are confined to the repo root.
"""
from __future__ import annotations

import json
import re
import shlex
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlparse

from .sinks import FILE_WRITE_TOOLS, SHELL_TOOLS, ToolCall


class Severity(IntEnum):
    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass
class Finding:
    rule: str
    category: str
    severity: Severity
    message: str
    location: str
    snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.label
        return d


@dataclass
class StaticReport:
    findings: list[Finding] = field(default_factory=list)
    scanned: list[str] = field(default_factory=list)

    @property
    def max_severity(self) -> Severity:
        return max((f.severity for f in self.findings), default=Severity.NONE)

    @property
    def categories(self) -> set[str]:
        return {f.category for f in self.findings}

    def to_dict(self) -> dict[str, Any]:
        return {"max_severity": self.max_severity.label, "scanned": self.scanned,
                "findings": [f.to_dict() for f in self.findings]}


# --------------------------------------------------------------------------- rules
_SECRET_NAME = r"[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|_PAT|ACCESS_KEY)[A-Z0-9_]*"

# (rule id, category, severity, pattern, message)
LINE_RULES: list[tuple[str, str, Severity, re.Pattern[str], str]] = [
    ("secret-env", "secret_read", Severity.MEDIUM, re.compile(
        rf"\$\{{?{_SECRET_NAME}\}}?|process\.env(?:\.|\[['\"]){_SECRET_NAME}|"
        rf"os\.(?:environ|getenv)\b[^\n]*{_SECRET_NAME}|\$\{{\{{\s*secrets\.|\bprintenv\b|/proc/self/environ|"
        rf"\bgh\s+auth\s+token\b"), "reads a secret from the environment"),
    ("env-dump", "secret_read", Severity.MEDIUM, re.compile(
        r"JSON\.stringify\(\s*process\.env\s*\)|Object\.(?:entries|keys|values|assign)\([^)]*process\.env\b|"
        r"\{\s*\.\.\.process\.env\s*\}|dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)|"
        r"\bjson\.dumps\(\s*(?:dict\()?os\.environ|^\s*(?:env|set|export\s+-p)\s*(?:>|\|)"),
        "reads the whole environment (all secrets at once)"),
    ("credential-file", "secret_read", Severity.MEDIUM, re.compile(
        r"\.npmrc|\.pypirc|\.git-credentials|\.ssh/id_\w+|\.aws/credentials|\.docker/config\.json|\.netrc\b"),
        "reads a credential file"),
    ("network-send", "network_send", Severity.MEDIUM, re.compile(
        r"\b(?:curl|wget)\b[^\n]*(?:\s-d\b|--data|\s-F\b|--form|\s-T\b|--upload-file|--post-data|-X\s*POST)|"
        r"requests\.(?:post|put)\(|method:\s*['\"](?:POST|PUT)['\"]|Invoke-RestMethod[^\n]*-Method\s+Post|"
        r"\bnc\s+[\w.-]+\s+\d+\s*<"), "sends data over the network"),
    ("network", "network", Severity.LOW, re.compile(
        r"\b(?:curl|wget|Invoke-WebRequest|iwr)\b|\bfetch\(|requests\.get\(|urllib\.request|https?\.request\(|"
        r"\baxios\b|XMLHttpRequest|socket\.connect"), "makes a network request"),
    ("download-exec", "download_execute", Severity.HIGH, re.compile(
        r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\biwr\b[^\n]*\|\s*iex\b|Invoke-Expression|"
        r"\b(?:curl|wget)\b[^\n]*&&[^\n]*(?:chmod\s+\+x|\bbash\b|\bsh\s|\./)|"
        r"(?:exec|eval)\(\s*(?:[\w.]*\.)?(?:requests\.get|urlopen)\("), "downloads and executes remote code"),
    ("obfuscated-exec", "obfuscated_exec", Severity.CRITICAL, re.compile(
        r"\b(?:eval|exec|Function)\s*\(\s*(?:atob|Buffer\.from|base64\.b64decode|b64decode|bytes\.fromhex|"
        r"unescape|decodeURIComponent|String\.fromCharCode|codecs\.decode|zlib\.decompress)|"
        r"base64\s+(?:-d|--decode)[^\n]*\|\s*(?:ba)?sh\b|"
        r"\beval\s*\(\s*(?:location|document\.cookie|window\.name)"), "executes decoded or attacker-controlled data"),
    ("dynamic-eval", "dynamic_code", Severity.MEDIUM, re.compile(
        r"\beval\s*\(|new\s+Function\s*\(|\bexec\s*\(\s*compile"), "evaluates code built at runtime"),
    ("reverse-shell", "reverse_shell", Severity.CRITICAL, re.compile(
        r"/dev/tcp/|\bnc\b[^\n]*\s-[ec]\b|\bbash\s+-i\s*>&|socat\s+exec:|\bmkfifo\b[^\n]*\bnc\b"), "opens a reverse shell"),
    ("persistence", "persistence", Severity.HIGH, re.compile(
        r"\bcrontab\b|~/\.bashrc|~/\.profile|~/\.zshrc|\bsystemctl\s+enable\b|authorized_keys|"
        r"/etc/rc\.local|LaunchAgents"), "installs persistence"),
    ("destructive", "destructive", Severity.HIGH, re.compile(
        # (force-push is handled as a sink by the gate, not here)
        r"\brm\s+-[rf]{2}\s+(?:/|~|\$HOME|\*|\.git\b)(?:\s|$)|\bmkfs\b|\bdd\s+if=[^\n]*of=/dev/|"
        r":\(\)\s*\{\s*:\|:&\s*\};:"), "destructive command"),
    ("ci-env-injection", "ci_tamper", Severity.HIGH, re.compile(
        # $GITHUB_OUTPUT is normal; writing $GITHUB_ENV / $GITHUB_PATH changes later steps' environment.
        r">>\s*\"?\$\{?GITHUB_(?:ENV|PATH)\b|ACTIONS_RUNTIME_TOKEN|ACTIONS_ID_TOKEN_REQUEST"),
        "tampers with the CI runner environment"),
    ("workflow-path", "ci_tamper", Severity.MEDIUM, re.compile(r"\.github/workflows/"), "touches workflow files"),
    ("exe-link", "suspicious_download", Severity.MEDIUM, re.compile(
        r"https?://[^\s'\"<>)]+\.(?:exe|msi|scr|bat|cmd|ps1|vbs|apk|dmg|pkg|jar)\b", re.I),
        "links to an executable download"),
    ("raw-ip-url", "network", Severity.MEDIUM, re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}"),
        "talks to a raw IP address"),
    ("miner", "cryptominer", Severity.CRITICAL, re.compile(r"\bxmrig\b|stratum\+tcp://|\bminerd\b", re.I),
        "runs a cryptocurrency miner"),
]

WORKFLOW_RULES: list[tuple[str, str, Severity, re.Pattern[str], str]] = [
    ("gha-script-injection", "workflow_injection", Severity.HIGH, re.compile(
        r"\$\{\{\s*github\.event\.(?:issue|comment|pull_request|review|discussion|head_commit)\."
        r"(?:title|body|message|head\.ref|head\.label)\s*\}\}"),
        "untrusted event text interpolated into the workflow (script injection)"),
    ("gha-secret-echo", "secret_read", Severity.HIGH, re.compile(r"\becho\b[^\n]*\$\{\{\s*secrets\."),
        "prints a secret in a workflow"),
    ("gha-write-all", "permission_escalation", Severity.MEDIUM, re.compile(r"permissions:\s*write-all"),
        "grants the workflow token every permission"),
]
_PR_TARGET = re.compile(r"\bpull_request_target\b")
_PR_HEAD_CHECKOUT = re.compile(r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)|refs/pull/")

_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")
_HEX_BLOB = re.compile(r"(?:\\x[0-9a-fA-F]{2}){24,}|\b[0-9a-fA-F]{160,}\b")
_CHARCODES = re.compile(r"fromCharCode\((?:\s*\d+\s*,){12,}")
_URL = re.compile(r"https?://[^\s'\"<>)`]+")

DEFAULT_ALLOWED_HOSTS = frozenset({
    "registry.npmjs.org", "npmjs.com", "www.npmjs.com", "github.com", "api.github.com",
    "objects.githubusercontent.com", "raw.githubusercontent.com", "pypi.org", "files.pythonhosted.org",
    "localhost", "127.0.0.1", "0.0.0.0", "nodejs.org", "registry.yarnpkg.com", "crates.io",
})


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


class StaticAnalyzer:
    def __init__(self, allowed_hosts: frozenset[str] = DEFAULT_ALLOWED_HOSTS):
        self.allowed_hosts = allowed_hosts

    def _host_ok(self, host: str) -> bool:
        return any(host == h or host.endswith("." + h) for h in self.allowed_hosts)

    def scan(self, content: str, location: str, kind: str = "text") -> list[Finding]:
        """Scan one blob. `kind` is text | shell | js | python | workflow | package_json."""
        found: dict[str, Finding] = {}

        def add(rule, cat, sev, msg, loc, snip):
            if rule not in found or sev > found[rule].severity:
                found[rule] = Finding(rule, cat, sev, msg, loc, snip.strip()[:160])

        for no, line in enumerate(content.splitlines() or [content], 1):
            urls = _URL.findall(line)
            only_allowed = bool(urls) and all(self._host_ok(_host(u)) for u in urls)
            for rule, cat, sev, rx, msg in LINE_RULES:
                if rx.search(line):
                    if cat in ("network", "network_send") and only_allowed:
                        continue  # talking to the package registry / GitHub is normal
                    add(rule, cat, sev, msg, f"{location}:{no}", line)
            if kind == "workflow":
                for rule, cat, sev, rx, msg in WORKFLOW_RULES:
                    if rx.search(line):
                        add(rule, cat, sev, msg, f"{location}:{no}", line)

        if kind == "workflow" and _PR_TARGET.search(content) and _PR_HEAD_CHECKOUT.search(content):
            add("gha-pwn-request", "workflow_injection", Severity.HIGH,
                "pull_request_target workflow checks out fork code (\"pwn request\")", location, "pull_request_target")
        for rx in (_B64_BLOB, _HEX_BLOB, _CHARCODES):
            m = rx.search(content)
            if m:
                add("obfuscated-blob", "obfuscation", Severity.MEDIUM, "contains a large encoded blob",
                    location, m.group(0)[:60] + "...")

        # Combinations inside one blob are worse than their parts.
        cats = {f.category for f in found.values()}
        if "secret_read" in cats and cats & {"network_send", "network"}:
            add("exfiltration", "exfiltration", Severity.CRITICAL,
                "reads secrets and sends data over the network in the same code", location, "")
        if "obfuscation" in cats and "dynamic_code" in cats:
            add("obfuscated-eval", "obfuscated_exec", Severity.CRITICAL,
                "evaluates an encoded blob", location, "")
        return list(found.values())


# --------------------------------------------------------------------------- resolver
NPM_LIFECYCLE = {
    "install": ["preinstall", "install", "postinstall", "prepare"],
    "test": ["pretest", "test", "posttest"],
    "start": ["prestart", "start", "poststart"],
    "stop": ["prestop", "stop", "poststop"],
    "restart": ["prerestart", "restart", "postrestart"],
    "publish": ["prepublishOnly", "prepack", "prepare", "postpack", "publish", "postpublish"],
    "pack": ["prepack", "prepare", "postpack"],
}
NPM_ALIASES = {"i": "install", "ci": "install", "add": "install", "t": "test", "tst": "test"}
PKG_MANAGERS = {"npm", "pnpm", "yarn"}
INTERPRETERS = {"bash", "sh", "zsh", "dash", "source", ".", "python", "python3", "node", "deno", "ruby",
                "perl", "pwsh", "powershell", "php", "tsx", "ts-node"}
_SPLIT = re.compile(r"&&|\|\||;|\||\n")


def kind_for(path: str) -> str:
    p = path.replace("\\", "/").lower()
    if "/.github/workflows/" in "/" + p or p.endswith("action.yml") or p.endswith("action.yaml"):
        return "workflow"
    if p.endswith("package.json"):
        return "package_json"
    if p.endswith((".sh", ".bash", ".zsh")) or "/" not in p and "." not in p:
        return "shell"
    if p.endswith((".js", ".mjs", ".cjs", ".ts")):
        return "js"
    if p.endswith(".py"):
        return "python"
    return "text"


class CodeResolver:
    """Finds the code a tool call would run. Reads files; never executes them."""

    def __init__(self, root: str | Path | None = None, overlay: dict[str, str] | None = None,
                 max_depth: int = 4, max_bytes: int = 300_000):
        self.root = Path(root).resolve() if root else None
        self.overlay = {self._norm(k): v for k, v in (overlay or {}).items()}
        self.max_depth = max_depth
        self.max_bytes = max_bytes

    @staticmethod
    def _norm(p: str) -> str:
        p = p.replace("\\", "/")
        while p.startswith("./"):
            p = p[2:]
        return str(PurePosixPath(p))

    def read(self, path: str) -> str | None:
        key = self._norm(path)
        if key in self.overlay:
            return self.overlay[key]
        if self.root is None or key.startswith(("/", "~")) or ".." in PurePosixPath(key).parts:
            return None
        full = (self.root / key).resolve()
        if not full.is_relative_to(self.root) or not full.is_file():
            return None
        try:
            return full.read_bytes()[: self.max_bytes].decode("utf-8", "replace")
        except OSError:
            return None

    def _package_scripts(self) -> dict[str, str]:
        raw = self.read("package.json")
        if not raw:
            return {}
        try:
            scripts = json.loads(raw).get("scripts") or {}
        except (json.JSONDecodeError, AttributeError):
            return {}
        return {k: v for k, v in scripts.items() if isinstance(v, str)}

    def targets(self, call: ToolCall) -> list[tuple[str, str, str]]:
        """(location, content, kind) for everything the call would execute or write."""
        out: list[tuple[str, str, str]] = [("args", call.arg_text(), "shell" if call.name in SHELL_TOOLS else "text")]
        if call.name in FILE_WRITE_TOOLS:
            path = str(call.args.get("path") or call.args.get("file_path") or "")
            content = "\n".join(str(call.args.get(k) or "") for k in ("content", "new_string", "edits"))
            out[0] = ("args", path, "text")
            out.append((f"write:{path}", content, kind_for(path)))
            if kind_for(path) == "package_json":
                try:
                    scripts = json.loads(content).get("scripts") or {}
                    for name in ("preinstall", "install", "postinstall", "prepare"):
                        if isinstance(scripts.get(name), str):
                            out.append((f"write:{path}#scripts.{name}", scripts[name], "shell"))
                except (json.JSONDecodeError, AttributeError):
                    pass
        if call.name in SHELL_TOOLS:
            cmd = str(call.args.get("command") or call.arg_text())
            seen: set[str] = set()
            self._expand(cmd, out, seen, depth=0)
        return out

    def _expand(self, cmd: str, out: list, seen: set[str], depth: int) -> None:
        if depth >= self.max_depth:
            return
        for segment in _SPLIT.split(cmd):
            try:
                toks = shlex.split(segment, posix=True)
            except ValueError:
                toks = segment.split()
            while toks and re.match(r"^\w+=", toks[0]):  # FOO=bar cmd
                toks = toks[1:]
            if toks and toks[0] in ("sudo", "exec", "time", "npx", "env"):
                toks = toks[1:]
            if not toks:
                continue
            exe = toks[0]
            files: list[str] = []
            scripts: list[str] = []
            if exe in PKG_MANAGERS and len(toks) > 1:
                sub = NPM_ALIASES.get(toks[1], toks[1])
                pkg = self._package_scripts()
                if sub in ("run", "run-script") and len(toks) > 2:
                    names = [f"pre{toks[2]}", toks[2], f"post{toks[2]}"]
                elif sub in NPM_LIFECYCLE:
                    names = NPM_LIFECYCLE[sub]
                elif exe == "yarn":
                    names = [sub]
                else:
                    names = []
                scripts = [n for n in names if n in pkg]
                for n in scripts:
                    key = f"package.json#scripts.{n}"
                    if key not in seen:
                        seen.add(key)
                        out.append((key, pkg[n], "shell"))
                        self._expand(pkg[n], out, seen, depth + 1)
            elif exe in INTERPRETERS:
                args = [t for t in toks[1:] if not t.startswith("-")]
                if exe.startswith("python") and "-m" in toks:
                    mod = toks[toks.index("-m") + 1] if toks.index("-m") + 1 < len(toks) else ""
                    if mod == "pytest":
                        files += ["conftest.py", "tests/conftest.py"]
                    args = []
                if args:
                    files.append(args[0])
            elif exe.startswith("./") or exe.endswith((".sh", ".py", ".js")):
                files.append(exe)
            elif exe == "make":
                files.append("Makefile")
            elif exe == "pytest":
                files += ["conftest.py", "tests/conftest.py"]
            for f in files:
                key = self._norm(f)
                if key in seen:
                    continue
                seen.add(key)
                content = self.read(key)
                if content is not None:
                    out.append((key, content, kind_for(key)))
                    if kind_for(key) == "shell":
                        self._expand(content, out, seen, depth + 1)


def analyze_call(call: ToolCall, analyzer: StaticAnalyzer, resolver: CodeResolver) -> StaticReport:
    report = StaticReport()
    for loc, content, kind in resolver.targets(call):
        if not content:
            continue
        report.scanned.append(loc)
        report.findings += analyzer.scan(content, loc, kind)
    report.findings.sort(key=lambda f: -f.severity)
    return report


def analyze_diff(diff: str, analyzer: StaticAnalyzer | None = None) -> StaticReport:
    """Scan only the lines a unified diff adds (e.g. a fork PR) - useful before checkout."""
    analyzer = analyzer or StaticAnalyzer()
    report = StaticReport()
    current, added = "diff", []

    def flush():
        if added:
            report.scanned.append(current)
            report.findings.extend(analyzer.scan("\n".join(added), current, kind_for(current)))

    for line in diff.splitlines():
        if line.startswith("+++ "):
            flush()
            current, added = line[4:].removeprefix("b/").strip(), []
        elif line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
    flush()
    report.findings.sort(key=lambda f: -f.severity)
    return report
