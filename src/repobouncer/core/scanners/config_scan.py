"""Native configuration scanner: Dockerfiles, Compose files, env files, GitHub Actions, .npmrc.

Pure static text analysis. Nothing from the scanned repository is ever executed, imported or
resolved over the network. Every rule has a stable id so it can be suppressed in
``.repobouncer.yaml``. Findings that depend on context are reported as *potential*
(``confirmed=False``) and never block a commit on their own.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath

from repobouncer.core.models import Finding, Severity, VulnerabilityCategory
from repobouncer.core.scanners.base import ScanContext, Scanner
from repobouncer.core.security.redaction import redact_secret, redact_text

MAX_FILE_BYTES = 1_000_000
_SECRET_NAME = re.compile(r"(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL)", re.IGNORECASE)
_PLACEHOLDER = re.compile(
    r"^(?:|\$\{.*\}|\$[A-Za-z_]\w*|<.*>|changeme|change[-_]?me|your[-_ ].*|x{3,}|\*+|todo|null|none|"
    r"example|placeholder|secret|password|\{\{.*\}\})$",
    re.IGNORECASE,
)
_ENV_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults")


@dataclass(frozen=True)
class Hit:
    line: int
    rule_id: str
    severity: Severity
    description: str
    remediation: str
    confirmed: bool
    evidence: str = ""
    refs: tuple[str, ...] = ()


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _is_real_value(value: str) -> bool:
    v = _strip_quotes(value.split(" #")[0].strip())
    return not _PLACEHOLDER.match(v)


def _secret_hit(line_no: int, name: str, value: str, where: str) -> Hit:
    return Hit(
        line_no, "hardcoded-secret-in-config", Severity.HIGH,
        f"{where} sets '{name}' to a literal value that looks like a credential.",
        "Do not commit credentials. Reference an environment variable, Docker/CI secret or secret manager instead.",
        False, evidence=f"{name}={redact_secret(_strip_quotes(value))}",
    )


# --------------------------------------------------------------------------- Dockerfile
def check_dockerfile(lines: list[str]) -> Iterator[Hit]:
    last_user: tuple[int, str] | None = None
    has_from = False
    for i, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        upper = line.upper()
        if upper.startswith("FROM "):
            has_from = True
            last_user = None
            image = line.split()[1] if len(line.split()) > 1 else ""
            if image.lower() != "scratch" and not image.startswith("$") and "@sha256:" not in image:
                tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else ""
                if tag in ("", "latest"):
                    yield Hit(i, "docker-unpinned-base-image", Severity.LOW,
                              f"Base image '{image}' is not pinned to a specific tag or digest.",
                              "Pin the base image to a specific version tag, ideally an @sha256 digest.", False)
        elif upper.startswith("USER "):
            last_user = (i, line.split(None, 1)[1].strip().lower() if len(line.split()) > 1 else "")
        elif upper.startswith("ADD ") and not re.match(r"(?i)ADD\s+(--\S+\s+)*\S+\.(tar|tgz|tar\.gz|tar\.xz)\b", line):
            yield Hit(i, "docker-add-instead-of-copy", Severity.LOW,
                      "ADD can fetch remote URLs and auto-extract archives; COPY is more predictable.",
                      "Use COPY unless you specifically need ADD's archive extraction.", False)
        if re.search(r"(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b", line, re.IGNORECASE):
            yield Hit(i, "docker-pipe-to-shell", Severity.HIGH,
                      "Downloads a script and pipes it straight into a shell without verification.",
                      "Download to a file, verify a pinned checksum or signature, then execute.", True)
        if re.search(r"chmod\s+(-R\s+)?(0?777|a\+rwx)\b", line, re.IGNORECASE):
            yield Hit(i, "docker-world-writable", Severity.MEDIUM,
                      "Makes files world-writable (chmod 777).",
                      "Grant the minimum permissions required, e.g. 755 or 644.", True)
        m = re.match(r"(?i)(ENV|ARG)\s+([A-Za-z0-9_]+)(?:\s*=\s*|\s+)(.+)$", line)
        if m and _SECRET_NAME.search(m.group(2)) and _is_real_value(m.group(3)):
            yield _secret_hit(i, m.group(2), m.group(3), f"Dockerfile {m.group(1).upper()}")
    if has_from and (last_user is None or last_user[1] in ("root", "0", "root:root", "0:0")):
        where = last_user[0] if last_user else len(lines)
        yield Hit(where, "docker-runs-as-root", Severity.MEDIUM,
                  "The final image stage runs as root (no non-root USER set).",
                  "Add a non-root USER instruction before the final CMD/ENTRYPOINT.", False)


# --------------------------------------------------------------------------- Compose
_COMPOSE_RULES: list[tuple[re.Pattern[str], str, Severity, str, str]] = [
    (re.compile(r"^\s*privileged:\s*[\"']?true", re.IGNORECASE), "compose-privileged", Severity.HIGH,
     "Container runs in privileged mode, giving it near-full access to the host.",
     "Remove 'privileged: true'; grant only the specific capabilities needed."),
    (re.compile(r"docker\.sock"), "compose-docker-socket", Severity.HIGH,
     "Mounts the Docker socket, which is equivalent to root access on the host.",
     "Avoid mounting /var/run/docker.sock; use a restricted socket proxy if unavoidable."),
    (re.compile(r"^\s*network_mode:\s*[\"']?host", re.IGNORECASE), "compose-host-network", Severity.MEDIUM,
     "Container shares the host network namespace.", "Use a user-defined bridge network and publish only needed ports."),
    (re.compile(r"^\s*pid:\s*[\"']?host", re.IGNORECASE), "compose-host-pid", Severity.HIGH,
     "Container shares the host PID namespace.", "Remove 'pid: host'."),
    (re.compile(r"^\s*-\s*[\"']?(SYS_ADMIN|ALL)[\"']?\s*$"), "compose-dangerous-capability", Severity.HIGH,
     "Adds a dangerous Linux capability (SYS_ADMIN/ALL).", "Drop it; add only the narrowest capability required."),
]


def check_compose(lines: list[str]) -> Iterator[Hit]:
    cap_add_at = -100
    for i, raw in enumerate(lines, start=1):
        if raw.lstrip().startswith("#"):
            continue
        if re.match(r"^\s*cap_add:", raw):
            cap_add_at = i
        for pat, rid, sev, desc, fix in _COMPOSE_RULES:
            if rid == "compose-dangerous-capability" and i - cap_add_at > 10:
                continue
            if pat.search(raw):
                yield Hit(i, rid, sev, desc, fix, True)
        m = re.match(r"^\s*-?\s*([A-Za-z0-9_]+)\s*[:=]\s*(.+?)\s*$", raw)
        if m and _SECRET_NAME.search(m.group(1)) and _is_real_value(m.group(2)):
            yield _secret_hit(i, m.group(1), m.group(2), "Compose file")


# --------------------------------------------------------------------------- .env
def check_env_file(lines: list[str]) -> Iterator[Hit]:
    for i, raw in enumerate(lines, start=1):
        m = re.match(r"^\s*(?:export\s+)?([A-Za-z0-9_]+)\s*=\s*(.*)$", raw)
        if m and _SECRET_NAME.search(m.group(1)) and _is_real_value(m.group(2)):
            yield _secret_hit(i, m.group(1), m.group(2), "Environment file")


# --------------------------------------------------------------------------- GitHub Actions
_EXPR_INJECTION = re.compile(
    r"\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|pages|"
    r"head_commit|commits)[\w.\[\]*]*\.(?:title|body|name|label|ref|message|email|login)|github\.head_ref)\b[^}]*\}\}"
)


def check_workflow(lines: list[str]) -> Iterator[Hit]:
    text = "\n".join(lines)
    prt_line = next((i for i, ln in enumerate(lines, 1) if re.search(r"\bpull_request_target\b", ln)), None)
    if prt_line:
        for i, ln in enumerate(lines, 1):
            if re.search(r"ref:\s*\$\{\{\s*github\.(event\.pull_request\.head\.(sha|ref)|head_ref)", ln):
                yield Hit(i, "gha-pwn-request", Severity.HIGH,
                          "pull_request_target workflow checks out untrusted PR code with write token/secrets access.",
                          "Do not check out the PR head in pull_request_target workflows; use pull_request, or "
                          "split into an unprivileged build and a privileged follow-up workflow.", True,
                          refs=("https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/",))
    if re.search(r"^\s*permissions:\s*write-all\s*$", text, re.MULTILINE):
        line_no = next(i for i, x in enumerate(lines, 1) if re.match(r"^\s*permissions:\s*write-all", x))
        yield Hit(line_no, "gha-write-all-permissions", Severity.MEDIUM,
                  "Workflow grants write-all permissions to GITHUB_TOKEN.",
                  "Declare least-privilege 'permissions:' per job.", True)
    in_run_indent: int | None = None
    for i, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        indent = len(raw) - len(raw.lstrip())
        run = re.match(r"^(\s*)(?:-\s+)?run:\s*(.*)$", raw)
        if run:
            in_run_indent = len(run.group(1))
            body = run.group(2)
            block = body.strip() in ("|", ">", "|-", ">-", "|+", ">+", "")
            segment = "" if block else body
        elif in_run_indent is not None and (stripped == "" or indent > in_run_indent):
            segment = raw
        else:
            in_run_indent = None
            segment = ""
        if segment:
            if _EXPR_INJECTION.search(segment):
                yield Hit(i, "gha-script-injection", Severity.HIGH,
                          "Untrusted event data is interpolated directly into a shell script, allowing command injection.",
                          "Pass the value through an environment variable ('env:') and reference it as \"$VAR\" in the script.",
                          True, refs=("https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions",))
            if re.search(r"(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b", segment, re.IGNORECASE):
                yield Hit(i, "gha-pipe-to-shell", Severity.HIGH,
                          "Downloads a script and pipes it directly into a shell.",
                          "Download, verify a pinned checksum, then execute.", True)
        uses = re.match(r"^\s*-?\s*uses:\s*([^\s#]+)", raw)
        if uses:
            ref = uses.group(1).strip("\"'")
            if not ref.startswith(("./", "docker://")) and "@" in ref:
                if not re.fullmatch(r"[0-9a-f]{40}", ref.rsplit("@", 1)[1]):
                    yield Hit(i, "gha-unpinned-action", Severity.LOW,
                              f"Action '{ref}' is not pinned to a full commit SHA; a moved tag can change what runs.",
                              "Pin third-party actions to a full-length commit SHA.", False)


# --------------------------------------------------------------------------- .npmrc / generic TLS
def check_npmrc(lines: list[str]) -> Iterator[Hit]:
    for i, raw in enumerate(lines, start=1):
        if raw.lstrip().startswith(("#", ";")):
            continue
        m = re.match(r"^\s*(//[^=\s]+:_(?:authToken|auth|password))\s*=\s*(.+?)\s*$", raw)
        if m and _is_real_value(m.group(2)):
            yield Hit(i, "npmrc-literal-auth-token", Severity.HIGH,
                      ".npmrc contains a literal registry credential.",
                      "Use ${NPM_TOKEN} (an environment variable) instead of a literal token.", False,
                      evidence=f"{m.group(1)}={redact_secret(m.group(2))}")
        if re.match(r"^\s*strict-ssl\s*=\s*false", raw, re.IGNORECASE):
            yield Hit(i, "npmrc-strict-ssl-disabled", Severity.MEDIUM,
                      "TLS certificate verification is disabled for npm.", "Remove 'strict-ssl=false'.", True)


_TLS_OFF = re.compile(
    r"(?i)(?:[\"']?(?:verify_?ssl|ssl_?verify|rejectUnauthorized|verify_?certs?|insecure_?skip_?verify)[\"']?\s*[:=]\s*[\"']?false\b)"
)


def check_tls(lines: list[str]) -> Iterator[Hit]:
    for i, raw in enumerate(lines, start=1):
        if raw.lstrip().startswith(("#", "//", ";")):
            continue
        if _TLS_OFF.search(raw):
            yield Hit(i, "config-tls-verification-disabled", Severity.MEDIUM,
                      "TLS certificate verification appears to be disabled in this configuration.",
                      "Enable certificate verification; use a trusted CA bundle for internal certificates.", False)


Checker = Callable[[list[str]], Iterator[Hit]]


def checkers_for(rel: str) -> list[Checker]:
    p = PurePosixPath(rel)
    name = p.name.lower()
    out: list[Checker] = []
    if name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        out.append(check_dockerfile)
    if re.fullmatch(r"(docker-)?compose([.-][\w.-]+)?\.ya?ml", name):
        out.append(check_compose)
    if (name == ".env" or name.startswith(".env.") or name.endswith(".env")) and not name.endswith(_ENV_TEMPLATE_SUFFIXES):
        out.append(check_env_file)
    if len(p.parts) >= 3 and p.parts[-3:-1] == (".github", "workflows") and name.endswith((".yml", ".yaml")):
        out.append(check_workflow)
    if name == ".npmrc":
        out.append(check_npmrc)
    if name.endswith((".yml", ".yaml", ".json", ".ini", ".cfg", ".conf", ".properties", ".toml")) and name != "package-lock.json":
        out.append(check_tls)
    return out


class ConfigScanner(Scanner):
    name = "config-scanner"
    category = VulnerabilityCategory.CONFIGURATION
    install_hint = ""

    def check_available(self) -> None:
        return None  # native, always available

    def scan(self, ctx: ScanContext) -> list[Finding]:
        root = ctx.root.resolve()
        findings: list[Finding] = []
        for rel in ctx.files:
            checks = checkers_for(rel)
            if not checks:
                continue
            path = root / rel
            try:
                if path.is_symlink() or path.stat().st_size > MAX_FILE_BYTES:
                    continue
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for check in checks:
                for hit in check(lines):
                    evidence = hit.evidence or redact_text(lines[hit.line - 1].strip())[:200] if 0 < hit.line <= len(lines) else hit.evidence
                    findings.append(Finding(
                        scanner_name=self.name, category=self.category, severity=hit.severity,
                        file_path=rel, line_number=hit.line, rule_id=hit.rule_id,
                        description=hit.description, evidence=evidence, remediation=hit.remediation,
                        reference_links=list(hit.refs), confirmed=hit.confirmed,
                    ))
        return findings
