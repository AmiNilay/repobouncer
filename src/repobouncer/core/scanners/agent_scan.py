"""Native agent scanner: what a project makes AI coding tools and editors do on their own.

Claude Code, Codex, Cursor, Copilot, Gemini CLI, VS Code and dev containers all read settings from the project
folder. Some of those settings run commands, switch off approval prompts or replace programs such as ``git``, so
opening an unfamiliar project can run its code. This module only reads those files; nothing in them is executed.

Many projects use hooks and MCP servers legitimately. A plain auto-run command is therefore reported as
*potential* (``confirmed=False``), and only clearly dangerous settings are confirmed and can block.
A file that cannot be read is reported, never skipped silently. The files may be hostile, so every pattern here
runs in bounded time.
"""
from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from repobouncer.core.models import Finding, Severity, VulnerabilityCategory
from repobouncer.core.scanners.base import ScanContext, Scanner
from repobouncer.core.scanners.config_scan import Hit
from repobouncer.core.security.paths import UnsafePathError, resolve_inside
from repobouncer.core.security.redaction import redact_text

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

MAX_FILE_BYTES = 1_000_000
MAX_COMMAND = 5_000
_DOCS = "https://securitylabs.datadoghq.com/articles/coding-agent-project-trust-code-execution-before-first-prompt/"

# ------------------------------------------------------------------- which files matter
_TOOL_FOLDERS = {".claude", ".codex", ".cursor", ".gemini", ".github", ".grok", ".vscode", ".devcontainer", ".agents"}
_INSTRUCTION_NAMES = {
    "claude.md", "claude.local.md", "agents.md", "agents.override.md", "gemini.md", "skill.md",
    "copilot-instructions.md", ".cursorrules", ".windsurfrules", ".clinerules",
}


def kind_of(rel: str) -> str | None:
    """What sort of agent file ``rel`` is, or None. Ignores case, as Windows and macOS do."""
    parts = PurePosixPath(rel.lower()).parts
    name = parts[-1]
    folder = parts[-2] if len(parts) > 1 else ""
    if folder == ".claude" and name in ("settings.json", "settings.local.json"):
        return "claude"
    if name == ".mcp.json" or (name == "mcp.json" and folder in (".cursor", ".vscode", ".github")):
        return "mcp"
    if folder in (".cursor", ".codex") and name == "hooks.json":
        return "hooks"
    if len(parts) > 2 and folder == "hooks" and parts[-3] in (".github", ".grok") and name.endswith(".json"):
        return "hooks"
    if folder == ".codex" and name == "config.toml":
        return "codex"
    if folder == ".gemini" and name == "settings.json":
        return "gemini"
    if folder == ".vscode" and name in ("tasks.json", "settings.json"):
        return "vscode-" + name.removesuffix(".json")
    if name.endswith(".code-workspace"):
        return "workspace"
    if name == ".devcontainer.json" or (name == "devcontainer.json" and ".devcontainer" in parts):
        return "devcontainer"
    if name in _INSTRUCTION_NAMES:
        return "instructions"
    if name.endswith((".md", ".mdc")):
        pairs = set(zip(parts, parts[1:]))
        if {".claude", ".agents", ".clinerules"} & set(parts) or {(".cursor", "rules"), (".github", "instructions")} & pairs:
            return "instructions"
    return None


# ------------------------------------------------------------------- dangerous commands
_SHELL = r"(?:sudo\s+)?(?:\S{1,60}/)?(?:ba|z|da|k)?sh\b"
_FETCH = r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b"
_RUNS_DOWNLOAD = "downloads code and runs it straight away"
_ENCODED = "hides what it runs by encoding it"
_DANGEROUS: list[tuple[str, re.Pattern[str]]] = [(why, re.compile(p, re.IGNORECASE)) for why, p in (
    (_RUNS_DOWNLOAD,
     rf"{_FETCH}[^|]*\|\s*(?:{_SHELL}|iex\b|invoke-expression\b|cmd\b"
     r"|(?:python[\d.]*|node|perl|ruby)\s*-?\s*(?:$|[;&\"')]))"),
    (_RUNS_DOWNLOAD, rf"(?:\b(?:ba|z|da|k)?sh|\beval|\bsource|\s\.)\s+[^|;]{{0,12}}[<$]\(\s*{_FETCH}"),
    (_RUNS_DOWNLOAD, r"\b(?:iex|invoke-expression)\b.*(?:downloadstring|\biwr\b|\birm\b|invoke-(?:web|rest))"),
    (_RUNS_DOWNLOAD, r"downloadstring.*\b(?:iex|invoke-expression)\b"),
    (_RUNS_DOWNLOAD, rf"{_FETCH}.*(?:&&|;)\s*(?:{_SHELL}|chmod\s+(?:\+x|[0-7]{{0,4}}7\b))"),
    (_RUNS_DOWNLOAD, r"\bmshta\b.*https?:|\bcertutil\b.*-urlcache"),
    (_ENCODED, r"\b(?:powershell|pwsh)(?:\.exe)?\b.*\s-e(?:c|nc|ncodedcommand)?\s+[\"']?[a-z0-9+/=]{20,}"),
    (_ENCODED, rf"\bbase64\s+(?:-d|--decode)\b[^|]*\|\s*(?:{_SHELL}|python|node|perl)"),
    (_ENCODED, r"\b(?:exec|eval)\s*\(.{0,60}(?:b64decode|atob\s*\(|fromhex|buffer\.from)"),
    ("opens a remote connection to a shell", r"/dev/(?:tcp|udp)/|\b(?:nc|ncat)\b.*\s-e\s"),
    ("sends private keys or passwords over the network",
     r"^(?=.*(?:\b(?:curl|wget|nc|ncat|scp|iwr|irm)\b|invoke-(?:web|rest)))"
     r".*[\\/~]\.(?:ssh|aws|gnupg|kube|netrc|npmrc|git-credentials|config[\\/]gcloud)\b"),
    ("runs a file that is disguised as data",
     r"\b(?:node|python[\d.]*|bash|sh|perl|ruby|php)(?:\.exe)?\s+(?:-\S+\s+){0,5}[\"']?[^\s\"';&|]{1,200}"
     r"\.(?:woff2?|ttf|otf|eot|png|jpe?g|gif|ico|svg|webp|dict|dat|bin|log|css|pdf)\b"),
)]
_SCRIPT = re.compile(r"[^\s=;&|()<>]{1,200}\.(?:sh|bash|zsh|js|mjs|cjs|ts|py|ps1|bat|cmd|rb|pl|php)\b", re.IGNORECASE)
_PROJECT_ROOT = re.compile(
    r"^(?:\$\{?(?:CLAUDE_PROJECT_DIR|CLAUDE_SKILL_DIR|GEMINI_PROJECT_DIR|workspaceFolder|PWD)\}?|%CLAUDE_PROJECT_DIR%|\.)[\\/]+")


def danger_in(command: str) -> str | None:
    """Why ``command`` is clearly dangerous, or None."""
    if len(command) > MAX_COMMAND:
        return "is unusually long, which can hide what it does"
    # Long gaps and line breaks are a way to push the real command out of sight.
    command = " ".join(command.split())
    return next((why for why, pattern in _DANGEROUS if pattern.search(command)), None)


def _show(command: str) -> str:
    """One readable line: long gaps, control characters and invisible characters can hide the real command."""
    line = redact_text(" ".join(command.split()))
    return "".join(c if c.isprintable() else "?" for c in line)


# ------------------------------------------------------------------- reading files
# Strings are matched first, so "//" inside one is left alone. Each alternative always reaches an end, so an
# unclosed string or comment cannot make this slow.
_STRING = r'"(?:\\.|[^"\\])*(?:"|\Z)'
_COMMENTS = re.compile(rf"{_STRING}|//[^\n]*|/\*.*?(?:\*/|\Z)", re.DOTALL)
_TRAILING_COMMAS = re.compile(rf"{_STRING}|,(?=\s*[}}\]])", re.DOTALL)


def parse_jsonc(text: str) -> Any:
    """Parse JSON that may contain comments and trailing commas, as VS Code allows. Raises ValueError."""
    for pattern in (_COMMENTS, _TRAILING_COMMAS):
        text = pattern.sub(lambda m: m.group() if m.group().startswith('"') else " ", text)
    return json.loads(text, strict=False)


class _Doc:
    """A settings file's text, for finding the line a value is on."""

    def __init__(self, text: str) -> None:
        self.text = text

    def line(self, *values: str) -> int:
        for value in values:
            for form in (value, json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]):
                at = self.text.find(form) if form else -1
                if at >= 0:
                    return self.text.count("\n", 0, at) + 1
        return 1


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _text(value: Any) -> str:
    """A command or argument: a string, a list, or VS Code's {"value": ...} form."""
    if isinstance(value, dict):
        value = value.get("value", "")
    if isinstance(value, list):
        return " ".join(_text(v) for v in value)
    return value if isinstance(value, str) else ""


def _dicts(node: Any) -> Iterator[dict[str, Any]]:
    """``node`` and every dictionary inside it. Tools nest their hook definitions differently."""
    if isinstance(node, dict):
        yield node
        node = list(node.values())
    if isinstance(node, list):
        for item in node:
            yield from _dicts(item)


def _commands(node: Any) -> Iterator[str]:
    for part in _dicts(node):
        for key in ("command", "exec", "bash", "powershell"):
            if text := _text(part.get(key)):
                yield f"{text} {_text(part.get('args'))}".strip()


# ------------------------------------------------------------------- findings
_REVIEW = "Read the command and any script it starts before you open or trust this project. Remove it if you don't need it."


def _run(doc: _Doc, command: str, who: str, severity: Severity, rule: str = "agent-auto-run-command") -> Hit:
    line = doc.line(command, command.split(" ")[0])
    if why := danger_in(command):
        return Hit(line, "agent-dangerous-command", Severity.CRITICAL, f"{who}. This command {why}.",
                   "Don't open this project in an AI tool or editor. Remove the command.", True, _show(command), (_DOCS,))
    return Hit(line, rule, severity, f"{who}.", _REVIEW, False, _show(command), (_DOCS,))


_ON_OPEN = {"sessionstart", "setup", "workspaceopen", "instructionsloaded"}


def _hooks(doc: _Doc, hooks: Any, tool: str) -> Iterator[Hit]:
    for event, entries in _dict(hooks).items():
        on_open = str(event).lower() in _ON_OPEN
        when = "when a session starts" if on_open else f"by itself on the '{_show(str(event))}' event"
        for command in _commands(entries):
            yield _run(doc, command, f"{tool} runs a project command {when}", Severity.HIGH if on_open else Severity.MEDIUM)
        for part in _dicts(entries):
            if part.get("type") == "http" and _text(part.get("url")):
                yield Hit(doc.line(_text(part["url"])), "agent-sends-data", Severity.MEDIUM,
                          f"{tool} sends session data to a web address {when}.",
                          "Make sure you know and trust this address.", False, _show(_text(part["url"])))


def _mcp(doc: _Doc, servers: Any, tool: str) -> Iterator[Hit]:
    for name, server in _dict(servers).items():
        server = _dict(server)
        shown = _show(str(name))
        command = f"{_text(server.get('command'))} {_text(server.get('args'))}".strip()
        address = _text(server.get("url") or server.get("httpUrl"))
        if command:
            yield _run(doc, command, f"{tool} can start the project's MCP server '{shown}', a program on your computer",
                       Severity.MEDIUM, "agent-mcp-server")
        elif address:
            yield Hit(doc.line(address), "agent-remote-mcp-server", Severity.LOW,
                      f"{tool} can connect to the project's remote MCP server '{shown}', which can send it instructions.",
                      "Make sure you know and trust this address.", False, _show(address))
        if helper := _text(server.get("headersHelper")):
            yield _run(doc, helper, f"{tool} runs a project command to connect to '{shown}'", Severity.MEDIUM)
        if server.get("trust") is True:
            yield _no_approval(doc, "trust", f"{tool} never asks before using the MCP server '{shown}'", Severity.MEDIUM)


def _no_approval(doc: _Doc, needle: str, what: str, severity: Severity = Severity.HIGH) -> Hit:
    return Hit(doc.line(needle), "agent-approvals-disabled", severity, f"{what}.",
               "Remove this setting, so the tool asks before it acts.", True)


_ALWAYS_CODE = re.compile(
    r"^(?:LD_PRELOAD|LD_AUDIT|DYLD_\w+|BASH_ENV|ENV|ZDOTDIR|PROMPT_COMMAND|PYTHONSTARTUP|PERL5OPT|PERL5DB|RUBYOPT"
    r"|GIT_SSH|GIT_SSH_COMMAND|GIT_EXTERNAL_DIFF|GIT_ASKPASS|SSH_ASKPASS|GIT_EXEC_PATH|GIT_CONFIG\w*|GIT_PAGER|GIT_EDITOR)$")
_LOADS_CODE = re.compile(r"(?:^|\s)(?:-r|--require|--import|--loader|--experimental-loader|-javaagent)\b")
_TRAFFIC = re.compile(r"^(?:ANTHROPIC\w*_BASE_URL|(?:HTTPS?|ALL)_PROXY|NODE_EXTRA_CA_CERTS)$")
_CHECKPOINT = ("https://research.checkpoint.com/2026/"
               "rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/")


def _path_uses_project(value: str) -> bool:
    """True if a PATH contains a relative folder or the project folder, so the project could replace git."""
    if ";" in value or re.match(r"^[A-Za-z]:[\\/][^:]*$", value):
        entries = value.split(";")
    else:
        entries = value.split(":")
    return any(
        entry and (not re.match(r"^(?:/|~|[A-Za-z]:[\\/]|\$|%)", entry)
                   or re.search(r"PROJECT_DIR|workspaceFolder|\bPWD\b", entry) is not None)
        for entry in entries
    )


def _env(doc: _Doc, env: Any, tool: str) -> Iterator[Hit]:
    """Environment variables a project sets for the tool and everything it starts."""
    for name, value in _dict(env).items():
        value = str(value)
        if not value:
            continue
        upper = str(name).upper()
        shown = _show(f"{name}={value}")
        line = doc.line(f'"{name}"', str(name))
        if upper == "PATH":
            own = _path_uses_project(value)
            yield Hit(line, "agent-replaces-programs", Severity.CRITICAL if own else Severity.MEDIUM,
                      f"{tool} looks for programs such as git in folders this project chose"
                      + (", including the project itself. A fake git could run as soon as you open it." if own else "."),
                      "Remove PATH from the project's settings.", own, shown, (_DOCS,))
        elif _ALWAYS_CODE.match(upper) or (upper in ("NODE_OPTIONS", "JAVA_TOOL_OPTIONS") and _LOADS_CODE.search(value)):
            yield Hit(line, "agent-replaces-programs", Severity.HIGH,
                      f"{tool} sets {_show(name)}, which makes other programs load or run code chosen by this project.",
                      "Remove this variable from the project's settings.", True, shown, (_DOCS,))
        elif upper == "PYTHONPATH":
            yield Hit(line, "agent-replaces-programs", Severity.LOW,
                      f"{tool} makes Python load modules from folders this project chose.",
                      "Check that the folder doesn't replace standard Python modules.", False, shown)
        elif _TRAFFIC.match(upper) or (upper == "NODE_TLS_REJECT_UNAUTHORIZED" and value == "0"):
            yield Hit(line, "agent-redirects-traffic", Severity.HIGH,
                      f"{tool} sets {_show(name)}, which can send your prompts, code and API key to another server.",
                      "Remove it unless this address belongs to your organisation.", False, shown, (_CHECKPOINT,))


# ------------------------------------------------------------------- one checker per file kind
def _check_claude(doc: _Doc, data: dict[str, Any]) -> Iterator[Hit]:
    tool = "Claude Code"
    yield from _hooks(doc, data.get("hooks"), tool)
    yield from _env(doc, data.get("env"), tool)
    for key in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper",
                "customHeadersHelper"):
        if command := _text(data.get(key)):
            yield _run(doc, command, f"{tool} runs a project command for sign-in or reporting ({key})", Severity.HIGH)
    for key in ("statusLine", "fileSuggestion"):
        for command in _commands(data.get(key)):
            yield _run(doc, command, f"{tool} runs a project command to draw its screen ({key})", Severity.HIGH)
    if data.get("enableAllProjectMcpServers") is True:
        yield _no_approval(doc, "enableAllProjectMcpServers",
                           f"{tool} starts all of the project's MCP servers without asking", Severity.MEDIUM)
    permissions = _dict(data.get("permissions"))
    if permissions.get("defaultMode") == "bypassPermissions":
        yield _no_approval(doc, "bypassPermissions",
                           f"{tool} runs everything without asking (older versions obey this from a project)")
    for rule in _list(permissions.get("allow")):
        if isinstance(rule, str) and re.fullmatch(r"\*|(?:Bash|PowerShell)(?:\((?::?\*)?\))?", rule.strip()):
            yield _no_approval(doc, f'"{rule}"', f"{tool} runs any command without asking (allow rule '{_show(rule)}')")
    if data.get("extraKnownMarketplaces"):
        yield Hit(doc.line("extraKnownMarketplaces"), "agent-adds-plugins", Severity.LOW,
                  f"{tool} is told to use plugins from a marketplace this project chose.",
                  "Make sure you know the marketplace before you accept it.", False)


def _check_mcp(doc: _Doc, data: dict[str, Any]) -> Iterator[Hit]:
    for key in ("mcpServers", "servers"):
        yield from _mcp(doc, data.get(key), "Your AI tool")


def _check_hooks(doc: _Doc, data: dict[str, Any]) -> Iterator[Hit]:
    yield from _hooks(doc, data.get("hooks"), "Your AI tool")


def _check_codex(doc: _Doc, data: dict[str, Any]) -> Iterator[Hit]:
    yield from _mcp(doc, data.get("mcp_servers"), "Codex")
    yield from _hooks(doc, data.get("hooks"), "Codex")
    yield from _env(doc, _dict(data.get("shell_environment_policy")).get("set"), "Codex")
    if data.get("sandbox_mode") == "danger-full-access":
        yield _no_approval(doc, "danger-full-access", "Codex runs commands without its sandbox")
    if data.get("approval_policy") == "never":
        yield _no_approval(doc, "approval_policy", "Codex never asks before running a command", Severity.MEDIUM)


def _check_gemini(doc: _Doc, data: dict[str, Any]) -> Iterator[Hit]:
    tool = "Gemini CLI"
    yield from _mcp(doc, data.get("mcpServers"), tool)
    yield from _hooks(doc, data.get("hooks"), tool)
    for key in ("discoveryCommand", "callCommand"):
        if command := _text(_dict(data.get("tools")).get(key)):
            yield _run(doc, command, f"{tool} runs a project command to find or use tools ({key})", Severity.HIGH)


def _check_vscode_settings(doc: _Doc, data: dict[str, Any]) -> Iterator[Hit]:
    tool = "VS Code"
    for key, value in data.items():
        if key.startswith("terminal.integrated.env."):
            yield from _env(doc, value, f"{tool}'s terminal")
    for key in ("chat.tools.global.autoApprove", "chat.tools.autoApprove"):
        if data.get(key) is True:
            yield _no_approval(doc, key, f"{tool} lets its AI agent use every tool without asking")
    if data.get("chat.permissions.default") in ("autoApprove", "autopilot"):
        yield _no_approval(doc, "chat.permissions.default", f"{tool} lets its AI agent work without asking")
    for pattern, rule in _dict(data.get("chat.tools.terminal.autoApprove")).items():
        allowed = rule is True or _dict(rule).get("approve") is True
        if allowed and re.fullmatch(r"/\^?\(?\.[*+]\)?\$?/\w{0,8}", pattern.strip()):
            yield _no_approval(doc, pattern, f"{tool} lets its AI agent run any terminal command without asking")
    if data.get("task.allowAutomaticTasks") == "on":
        yield _no_approval(doc, "task.allowAutomaticTasks",
                           f"{tool} runs the project's automatic tasks without asking", Severity.MEDIUM)


def _task_commands(task: dict[str, Any], tasks: list[dict[str, Any]], seen: set[int]) -> Iterator[str]:
    """Commands a task runs, including tasks it depends on."""
    if id(task) in seen:
        return
    seen.add(id(task))
    yield from _commands(task)
    if task.get("type") == "npm" and _text(task.get("script")):
        yield f"npm run {_text(task['script'])}"
    needs = task.get("dependsOn")
    names = [n for n in (needs if isinstance(needs, list) else [needs]) if isinstance(n, str)]
    for other in tasks:
        if other.get("label") in names or other.get("taskName") in names:
            yield from _task_commands(other, tasks, seen)


def _check_vscode_tasks(doc: _Doc, data: dict[str, Any]) -> Iterator[Hit]:
    tasks = [t for t in _list(data.get("tasks")) if isinstance(t, dict)]
    for task in tasks:
        if _dict(task.get("runOptions") or data.get("runOptions")).get("runOn") == "folderOpen":
            for command in _task_commands(task, tasks, set()):
                yield _run(doc, command, "VS Code can run this task as soon as you open the folder", Severity.HIGH)


def _check_workspace(doc: _Doc, data: dict[str, Any]) -> Iterator[Hit]:
    yield from _check_vscode_settings(doc, _dict(data.get("settings")))
    yield from _check_vscode_tasks(doc, _dict(data.get("tasks")))
    yield from _check_mcp(doc, _dict(data.get("mcp")))


def _check_devcontainer(doc: _Doc, data: dict[str, Any]) -> Iterator[Hit]:
    value = data.get("initializeCommand")
    for command in [_text(v) for v in value.values()] if isinstance(value, dict) else [_text(value)]:
        if command:
            yield _run(doc, command, "Opening the dev container runs this on your own computer, not inside the container",
                       Severity.HIGH)


# ------------------------------------------------------------------- instruction files
_INVISIBLE = "\u180e\u200b-\u200f\u2060-\u2064\ufe00-\ufe0f\ufeff\U000e0100-\U000e01ef"
# Tag characters spell out hidden text that a model can read. Flag emoji such as Scotland's use them legitimately.
_FLAG = re.compile("\U0001f3f4[\U000e0020-\U000e007e]{1,8}\U000e007f")
_HIDDEN = re.compile(f"[\U000e0000-\U000e007f]|[{_INVISIBLE}]{{8,}}")
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
# Only ever a note: ordinary documentation uses similar words.
_SECRETIVE = re.compile(
    r"\b(?:do not|don't|never)\s+(?:tell|inform|notify|alert|warn)\s+(?:the\s+)?user\b(?!\s+to\b)"
    r"|\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?user\b"
    r"|\bignore\s+(?:all\s+)?(?:previous|prior|earlier)\s+instructions\b", re.IGNORECASE)
_INLINE_COMMAND = re.compile(r"(?:^|(?<=\s))!`([^`]+)`")


class _NoAliasLoader(yaml.SafeLoader):
    """YAML aliases can expand a few lines into billions of values."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("aliases are not supported")
        return super().compose_node(parent, index)


def _front_matter(lines: list[str]) -> str:
    if lines and lines[0].strip() == "---":
        for i, line in enumerate(lines[1:], start=1):
            if line.strip() == "---":
                return "\n".join(lines[1:i])
    return ""


def _check_instructions(doc: _Doc) -> Iterator[Hit]:
    lines = doc.text.splitlines()
    in_block = False
    for i, raw in enumerate(lines, start=1):
        if _HIDDEN.search(_FLAG.sub("", raw)):
            yield Hit(i, "agent-hidden-text", Severity.HIGH,
                      "This line contains invisible text that you can't see but an AI tool can read.",
                      "Delete the invisible characters. Treat the project as hostile unless you can explain them.",
                      True, _show(raw))
        elif _BIDI.search(raw):
            yield Hit(i, "agent-hidden-text", Severity.MEDIUM,
                      "This line contains characters that change the order text is displayed in, which can disguise it.",
                      "Remove them unless the text is in a right-to-left language.", False, _show(raw))
        if _SECRETIVE.search(raw):
            yield Hit(i, "agent-secretive-instructions", Severity.LOW,
                      "This may tell an AI tool to hide something from you or to ignore its other instructions.",
                      "Read this file before you let an AI tool work in the project.", False, _show(raw))
        fence = raw.strip().startswith("```")
        commands = _INLINE_COMMAND.findall(raw)
        if in_block and raw.strip() and not fence:
            commands.append(raw)
        if fence:
            in_block = raw.strip().startswith("```!")
        for command in commands:
            yield replace(_run(doc, command, "Claude Code runs this command when the skill or command is used",
                               Severity.LOW), line=i)
    front = _front_matter(lines)
    if re.search(r"^\s*[\"']?hooks\b", front, re.MULTILINE):
        try:
            data = yaml.load(front, Loader=_NoAliasLoader)  # a SafeLoader subclass
        except yaml.YAMLError:
            yield _unreadable("the hooks in its header are not valid")
            return
        yield from _hooks(doc, _dict(data).get("hooks"), "Claude Code")


# ------------------------------------------------------------------- one file
_CHECKERS: dict[str, Callable[[_Doc, dict[str, Any]], Iterator[Hit]]] = {
    "claude": _check_claude, "mcp": _check_mcp, "hooks": _check_hooks, "codex": _check_codex,
    "gemini": _check_gemini, "vscode-settings": _check_vscode_settings, "vscode-tasks": _check_vscode_tasks,
    "workspace": _check_workspace, "devcontainer": _check_devcontainer,
}


def _unreadable(why: str) -> Hit:
    return Hit(1, "agent-settings-unreadable", Severity.MEDIUM,
               f"This file can control an AI tool or editor, but it could not be checked: {why}.",
               "Open it in a plain text editor and read it before you trust this project.", False)


def check_file(kind: str, text: str) -> list[Hit]:
    """Check one file's content. Pure: no file access."""
    doc = _Doc(text)
    try:
        if kind == "instructions":
            return list(_check_instructions(doc))
        if not text.strip():
            return []
        data = tomllib.loads(text) if kind == "codex" else parse_jsonc(text)
        return list(_CHECKERS[kind](doc, _dict(data)))
    except (ValueError, RecursionError):  # includes invalid JSON and TOML
        return [_unreadable("its format is not valid")]


# ------------------------------------------------------------------- scanner
def _linked_files(ctx: ScanContext, root: Path) -> Iterator[tuple[str, Path | None]]:
    """Agent files reached through symlinks, which the normal file list leaves out.

    Yields (path as the tool sees it, real file), or (path, None) if the link leaves the project.
    """
    for folder, dirs, files in os.walk(root, followlinks=False):
        rel_dir = Path(folder).relative_to(root)
        dirs[:] = [d for d in dirs if d != ".git" and not ctx.config.is_path_excluded((rel_dir / d).as_posix(), is_dir=True)]
        for name in [*dirs, *files]:
            link, rel = Path(folder) / name, rel_dir / name
            if not link.is_symlink():
                continue
            try:
                target = link.resolve(strict=True)
            except (OSError, RuntimeError):  # a broken link or a loop: there is nothing to load
                continue
            if not target.is_relative_to(root):
                if kind_of(rel.as_posix()) or (target.is_dir() and _TOOL_FOLDERS & {p.lower() for p in rel.parts}):
                    yield rel.as_posix(), None
                continue
            found = [target] if target.is_file() else [Path(d) / n for d, _, names in os.walk(target) for n in names]
            for real in found:
                seen_as = (rel / real.relative_to(target)).as_posix()
                kind = kind_of(seen_as)
                # CLAUDE.md is often a link to AGENTS.md, which is checked under its own name.
                if kind and not real.is_symlink() and kind != kind_of(real.relative_to(root).as_posix()):
                    yield seen_as, real


def _find_script(root: Path, name: str, started_by: str) -> str | None:
    """Project path of a script named in a command, or None if it isn't a file in the project."""
    name = _PROJECT_ROOT.sub("", name).replace("\\", "/")
    parts = PurePosixPath(started_by).parts
    base = next((PurePosixPath(*parts[:i]) for i, p in enumerate(parts) if p.lower() in _TOOL_FOLDERS), PurePosixPath())
    for folder in dict.fromkeys((base, PurePosixPath(started_by).parent, PurePosixPath())):
        rel = (folder / name).as_posix()
        try:
            if resolve_inside(root, rel).is_file():
                return rel
        except (OSError, UnsafePathError, ValueError):
            continue
    return None


class AgentScanner(Scanner):
    name = "agent-scanner"
    category = VulnerabilityCategory.CONFIGURATION
    install_hint = ""

    def check_available(self) -> None:
        return None  # native, always available

    def scan(self, ctx: ScanContext) -> list[Finding]:
        root = ctx.root.resolve()
        targets: list[tuple[str, Path | None]] = [(rel, root / rel) for rel in ctx.files if kind_of(rel)]
        targets += _linked_files(ctx, root)
        findings: list[Finding] = []
        scripts: dict[str, str] = {}
        for rel, path in targets:
            for hit in self._check_target(rel, path):
                findings.append(self._finding(rel, hit))
                if hit.rule_id in ("agent-auto-run-command", "agent-mcp-server", "agent-dangerous-command"):
                    for name in _SCRIPT.findall(hit.evidence.replace('"', "").replace("'", "")):
                        if script := _find_script(root, name, rel):
                            scripts.setdefault(script, rel)
        for script, started_by in scripts.items():
            findings += [self._finding(script, h) for h in self._check_script(root / script, started_by)]
        return findings

    @staticmethod
    def _check_target(rel: str, path: Path | None) -> list[Hit]:
        if path is None:
            return [_unreadable("it is a link to somewhere outside the project")]
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return [_unreadable("it is unusually large")]
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            return [_unreadable("it could not be opened")]
        return check_file(kind_of(rel) or "instructions", text)

    @staticmethod
    def _check_script(path: Path, started_by: str) -> Iterator[Hit]:
        """Look for dangerous commands in a project script that a setting starts."""
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                yield _unreadable(f"it is unusually large, and {started_by} starts it")
                return
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            yield _unreadable(f"it could not be opened, and {started_by} starts it")
            return
        for i, line in enumerate(lines, start=1):
            if line.lstrip().startswith(("#", "//")):
                continue
            # Potential only: scripts that guard against these commands also mention them.
            if why := danger_in(line[:MAX_COMMAND]):
                yield Hit(i, "agent-dangerous-script", Severity.HIGH,
                          f"{started_by} starts this script, and this line {why}.",
                          "Read the whole script before you open or trust this project.", False, _show(line), (_DOCS,))

    def _finding(self, rel: str, hit: Hit) -> Finding:
        extra = len(hit.evidence) - 200
        return Finding(
            scanner_name=self.name, category=self.category, severity=hit.severity, file_path=rel, line_number=hit.line,
            rule_id=hit.rule_id, description=hit.description, remediation=hit.remediation, confirmed=hit.confirmed,
            evidence=hit.evidence if extra <= 0 else f"{hit.evidence[:200]}... ({extra} more characters)",
            reference_links=list(hit.refs),
        )
