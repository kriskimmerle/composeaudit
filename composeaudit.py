#!/usr/bin/env python3
"""composeaudit - Docker Compose Security Auditor.

Static security analysis of docker-compose.yml files. Detects privileged
containers, dangerous capabilities, Docker socket mounts, host networking,
missing resource limits, hardcoded secrets, and more.

Zero dependencies. Stdlib only. Python 3.8+.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

__version__ = "0.1.0"

# ── Severity ────────────────────────────────────────────────────────

class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def score(self) -> int:
        return {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3, "INFO": 0}[self.value]


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    message: str
    file: str
    service: str = ""
    line: int = 0
    evidence: str = ""
    fix: str = ""

    def to_dict(self) -> dict:
        d: dict = {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
            "file": self.file,
        }
        if self.service:
            d["service"] = self.service
        if self.line:
            d["line"] = self.line
        if self.evidence:
            d["evidence"] = self.evidence
        if self.fix:
            d["fix"] = self.fix
        return d


# ── Minimal YAML-subset Parser ──────────────────────────────────────
#
# Handles the subset of YAML used in docker-compose files:
# - Mappings (key: value)
# - Sequences (- item)
# - Nested indentation
# - Quoted strings
# - Inline comments
# NOT handled: anchors, flow mappings, multi-line scalars, merge keys
# This is sufficient for security auditing of compose files.

def _strip_comment(line: str) -> str:
    """Remove inline YAML comments (respecting quoted strings)."""
    in_quote = None
    for i, ch in enumerate(line):
        if ch in ('"', "'"):
            if in_quote == ch:
                in_quote = None
            elif in_quote is None:
                in_quote = ch
        elif ch == '#' and in_quote is None:
            return line[:i].rstrip()
    return line


def _unquote(val: str) -> str:
    """Remove surrounding quotes."""
    val = val.strip()
    if len(val) >= 2:
        if (val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'"):
            return val[1:-1]
    return val


def _parse_compose(content: str) -> dict:
    """Parse docker-compose YAML into a dict with service data.

    Purpose-built for compose files. Handles:
    - Top-level keys (services, volumes, networks)
    - Service definitions with nested properties
    - List values (- item syntax)
    - Nested mapping values (deploy.resources.limits)

    Returns dict like: {"services": {"web": {"image": "...", "ports": [...]}}}
    """
    lines = content.split("\n")
    result: dict = {}

    # State tracking
    # Each entry: (indent, target_dict, pending_list_key)
    # We track the hierarchy of dicts we're building
    stack: List[Tuple[int, dict]] = [(-1, result)]
    current_list_key: Optional[str] = None
    current_list_owner: Optional[dict] = None

    for raw_line in lines:
        stripped = _strip_comment(raw_line).rstrip()
        if not stripped or stripped.lstrip().startswith("#"):
            continue

        indent = len(raw_line) - len(raw_line.lstrip())

        # Pop stack entries that are at same or deeper indent
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        _, current_dict = stack[-1]

        # Sequence item: "- value"
        seq_match = re.match(r'^(\s*)-\s+(.*)$', raw_line)
        if seq_match:
            item_val = _unquote(seq_match.group(2).strip())
            if current_list_key and current_list_owner is not None:
                lst = current_list_owner.get(current_list_key)
                if not isinstance(lst, list):
                    current_list_owner[current_list_key] = []
                    lst = current_list_owner[current_list_key]
                lst.append(item_val)
            continue

        # Mapping: "key: value" or "key:"
        kv_match = re.match(r'^(\s*)([\w][\w.-]*)\s*:\s*(.*)', raw_line)
        if kv_match:
            key = kv_match.group(2)
            val_str = _unquote(kv_match.group(3).strip())

            current_list_key = None
            current_list_owner = None

            if val_str:
                current_dict[key] = val_str
            else:
                # Empty value — could be a mapping or list parent
                new_dict: dict = {}
                current_dict[key] = new_dict
                stack.append((indent, new_dict))
                # This might be a list parent — set it up
                current_list_key = key
                current_list_owner = current_dict
            continue

    return result


def _get_nested(data: dict, *keys: str, default: Any = None) -> Any:
    """Get nested dict value."""
    current = data
    for k in keys:
        if isinstance(current, dict) and k in current:
            current = current[k]
        else:
            return default
    return current


# ── Knowledge Base ──────────────────────────────────────────────────

# Dangerous Linux capabilities
DANGEROUS_CAPS: Dict[str, str] = {
    "SYS_ADMIN": "nearly equivalent to full root access",
    "SYS_PTRACE": "can inspect/modify any process",
    "SYS_RAWIO": "raw I/O access to hardware",
    "SYS_MODULE": "can load/unload kernel modules",
    "NET_ADMIN": "full network stack control",
    "NET_RAW": "can craft arbitrary network packets",
    "DAC_OVERRIDE": "bypasses file permission checks",
    "DAC_READ_SEARCH": "bypasses file read permission checks",
    "SETUID": "can change process UID",
    "SETGID": "can change process GID",
    "SYS_CHROOT": "can use chroot()",
    "AUDIT_WRITE": "can write to audit log",
    "MKNOD": "can create device files",
    "SYS_BOOT": "can reboot the system",
    "SYS_TIME": "can change system clock",
    "LINUX_IMMUTABLE": "can modify immutable files",
    "MAC_ADMIN": "can modify MAC (SELinux/AppArmor) config",
    "MAC_OVERRIDE": "can override MAC policy",
    "BPF": "can use BPF operations",
    "PERFMON": "can use perf_event_open",
}

# Sensitive host paths
SENSITIVE_PATHS: Dict[str, str] = {
    "/var/run/docker.sock": "Docker socket — full host Docker control",
    "/run/docker.sock": "Docker socket — full host Docker control",
    "/etc": "host system configuration",
    "/etc/shadow": "password hashes",
    "/etc/passwd": "user database",
    "/root": "root home directory",
    "/proc": "host process information",
    "/sys": "host kernel parameters",
    "/dev": "host devices",
    "/boot": "host boot files",
    "/var/log": "host log files",
    "/home": "all user home directories",
}

# Secret patterns in environment values
SECRET_PATTERNS = [
    # KEY=VALUE patterns where key contains sensitive words
    (re.compile(r'[\w]*(?:password|passwd|pwd|secret|token|api[_-]?key|auth[_-]?token|access[_-]?key|private[_-]?key)[\w]*\s*[:=]\s*[^\s${}]+', re.I), "hardcoded secret"),
    # Known API key formats
    (re.compile(r'ghp_[a-zA-Z0-9]{36}'), "GitHub PAT"),
    (re.compile(r'sk-[a-zA-Z0-9]{48}'), "OpenAI API key"),
    (re.compile(r'sk-proj-[a-zA-Z0-9_-]+'), "OpenAI project key"),
    (re.compile(r'AKIA[0-9A-Z]{16}'), "AWS access key"),
    (re.compile(r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----', re.I), "private key"),
    (re.compile(r'xox[bpsa]-[a-zA-Z0-9-]+'), "Slack token"),
    (re.compile(r'sk_live_[a-zA-Z0-9]+'), "Stripe key"),
]


# ── Scan Result ─────────────────────────────────────────────────────

@dataclass
class ScanResult:
    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    services_found: int = 0

    @property
    def risk_score(self) -> int:
        return min(sum(f.severity.score for f in self.findings), 100)

    @property
    def grade(self) -> str:
        s = self.risk_score
        if s == 0: return "A+"
        elif s <= 10: return "A"
        elif s <= 20: return "B"
        elif s <= 35: return "C"
        elif s <= 50: return "D"
        else: return "F"

    @property
    def risk_label(self) -> str:
        s = self.risk_score
        if s == 0: return "SAFE"
        elif s <= 20: return "LOW"
        elif s <= 50: return "MODERATE"
        elif s <= 75: return "HIGH"
        else: return "CRITICAL"


def _truncate(text: str, maxlen: int = 120) -> str:
    text = text.strip()
    return text[:maxlen - 3] + "..." if len(text) > maxlen else text


# ── Rules ───────────────────────────────────────────────────────────

def _find_line(content: str, pattern: str, service_name: str = "") -> int:
    """Find the line number of a pattern in content, optionally scoped to a service."""
    lines = content.split("\n")
    in_service = not service_name
    service_indent = -1

    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        indent = len(line) - len(line.lstrip())

        # Track service context
        if service_name and not in_service:
            if re.match(rf'^\s+{re.escape(service_name)}\s*:', line):
                in_service = True
                service_indent = indent
                continue
        elif service_name and in_service and indent <= service_indent and stripped:
            # Left the service block
            if not line[service_indent:].startswith(" "):
                in_service = False
                continue

        if in_service and pattern.lower() in stripped.lower():
            return i

    return 0


def _scan_service(service_name: str, service_data: Any, filepath: str,
                  content: str, result: ScanResult) -> None:
    """Run all security rules against a single service."""
    if not isinstance(service_data, dict):
        return

    # CA001: Privileged mode
    if str(service_data.get("privileged", "")).lower() == "true":
        result.findings.append(Finding(
            rule_id="CA001",
            severity=Severity.CRITICAL,
            message="Container runs in privileged mode — has full host access",
            file=filepath, service=service_name,
            line=_find_line(content, "privileged:", service_name),
            evidence="privileged: true",
            fix="Remove privileged: true; use specific capabilities instead",
        ))

    # CA002: Dangerous capabilities
    cap_add = service_data.get("cap_add", [])
    if isinstance(cap_add, list):
        for item in cap_add:
            cap = str(item).strip().upper()
            if cap == "ALL":
                result.findings.append(Finding(
                    rule_id="CA002",
                    severity=Severity.CRITICAL,
                    message="ALL capabilities added — equivalent to privileged mode",
                    file=filepath, service=service_name,
                    line=_find_line(content, "ALL", service_name),
                    evidence="cap_add: ALL",
                    fix="Add only the specific capabilities needed",
                ))
                break
            elif cap in DANGEROUS_CAPS:
                result.findings.append(Finding(
                    rule_id="CA002",
                    severity=Severity.HIGH,
                    message=f"Dangerous capability {cap}: {DANGEROUS_CAPS[cap]}",
                    file=filepath, service=service_name,
                    line=_find_line(content, cap, service_name),
                    evidence=f"cap_add: {cap}",
                    fix=f"Remove {cap} if not strictly required",
                ))

    # CA003: Docker socket mount
    volumes = service_data.get("volumes", [])
    if isinstance(volumes, list):
        for vol in volumes:
            vol_str = str(vol) if isinstance(vol, str) else ""
            if isinstance(vol, dict):
                vol_str = str(vol.get("source", "")) + ":" + str(vol.get("target", ""))

            for sensitive_path, desc in SENSITIVE_PATHS.items():
                if sensitive_path in vol_str:
                    sev = Severity.CRITICAL if "docker.sock" in sensitive_path else Severity.HIGH
                    result.findings.append(Finding(
                        rule_id="CA003",
                        severity=sev,
                        message=f"Sensitive host path mounted: {desc}",
                        file=filepath, service=service_name,
                        line=_find_line(content, sensitive_path, service_name),
                        evidence=_truncate(vol_str),
                        fix=f"Remove mount of {sensitive_path} or use read-only mode (:ro)",
                    ))

            # Check for read-write mount of host root
            if vol_str.startswith("/:/") or vol_str.startswith("/ :"):
                result.findings.append(Finding(
                    rule_id="CA003",
                    severity=Severity.CRITICAL,
                    message="Host root filesystem mounted",
                    file=filepath, service=service_name,
                    line=_find_line(content, vol_str[:3], service_name),
                    evidence=_truncate(vol_str),
                    fix="Never mount the host root filesystem",
                ))

    # CA004: Host network mode
    net_mode = str(service_data.get("network_mode", ""))
    if net_mode.lower() == "host":
        result.findings.append(Finding(
            rule_id="CA004",
            severity=Severity.HIGH,
            message="Host network mode — container shares host network stack",
            file=filepath, service=service_name,
            line=_find_line(content, "network_mode:", service_name),
            evidence="network_mode: host",
            fix="Use a custom bridge network instead",
        ))

    # CA005: Host PID namespace
    pid_mode = str(service_data.get("pid", ""))
    if pid_mode.lower() == "host":
        result.findings.append(Finding(
            rule_id="CA005",
            severity=Severity.HIGH,
            message="Host PID namespace — can see and signal host processes",
            file=filepath, service=service_name,
            line=_find_line(content, "pid:", service_name),
            evidence="pid: host",
            fix="Remove pid: host unless process inspection is required",
        ))

    # CA006: Host IPC namespace
    ipc_mode = str(service_data.get("ipc", ""))
    if ipc_mode.lower() == "host":
        result.findings.append(Finding(
            rule_id="CA006",
            severity=Severity.HIGH,
            message="Host IPC namespace — shared memory with host processes",
            file=filepath, service=service_name,
            line=_find_line(content, "ipc:", service_name),
            evidence="ipc: host",
            fix="Remove ipc: host unless shared memory is required",
        ))

    # CA007: No resource limits
    deploy = service_data.get("deploy", {})
    has_limits = False
    if isinstance(deploy, dict):
        resources = deploy.get("resources", {})
        if isinstance(resources, dict):
            limits = resources.get("limits", {})
            if isinstance(limits, dict) and limits:
                has_limits = True
    # Also check mem_limit/cpus (compose v2 short syntax)
    if service_data.get("mem_limit") or service_data.get("cpus"):
        has_limits = True

    if not has_limits:
        result.findings.append(Finding(
            rule_id="CA007",
            severity=Severity.MEDIUM,
            message="No resource limits — container could exhaust host resources",
            file=filepath, service=service_name,
            fix="Add deploy.resources.limits with memory and CPU limits",
        ))

    # CA008: Hardcoded secrets in environment
    env = service_data.get("environment", {})
    env_items: List[str] = []
    if isinstance(env, list):
        env_items = [str(e) for e in env]
    elif isinstance(env, dict):
        env_items = [f"{k}={v}" for k, v in env.items()]

    for env_str in env_items:
        for pattern, desc in SECRET_PATTERNS:
            if pattern.search(env_str):
                # Mask the value for evidence
                if "=" in env_str:
                    key_part = env_str.split("=")[0]
                    evidence = f"{key_part}=****"
                else:
                    evidence = "****"
                result.findings.append(Finding(
                    rule_id="CA008",
                    severity=Severity.HIGH,
                    message=f"Hardcoded secret in environment: {desc}",
                    file=filepath, service=service_name,
                    line=_find_line(content, env_str.split("=")[0] if "=" in env_str else env_str, service_name),
                    evidence=evidence,
                    fix="Use Docker secrets, .env file, or external secret manager",
                ))
                break

    # CA009: Image without explicit tag or using :latest
    image = str(service_data.get("image", ""))
    if image and not service_data.get("build"):
        if ":" not in image:
            result.findings.append(Finding(
                rule_id="CA009",
                severity=Severity.MEDIUM,
                message="Image has no explicit tag — defaults to :latest",
                file=filepath, service=service_name,
                line=_find_line(content, "image:", service_name),
                evidence=f"image: {image}",
                fix="Pin to a specific image tag or digest",
            ))
        elif image.endswith(":latest"):
            result.findings.append(Finding(
                rule_id="CA009",
                severity=Severity.MEDIUM,
                message="Image uses :latest tag — not reproducible",
                file=filepath, service=service_name,
                line=_find_line(content, "image:", service_name),
                evidence=f"image: {image}",
                fix="Pin to a specific image version",
            ))

    # CA010: No healthcheck
    if "healthcheck" not in service_data:
        result.findings.append(Finding(
            rule_id="CA010",
            severity=Severity.LOW,
            message="No healthcheck configured",
            file=filepath, service=service_name,
            fix="Add a healthcheck to detect container failures",
        ))

    # CA011: Running as root (no user specified)
    if "user" not in service_data:
        result.findings.append(Finding(
            rule_id="CA011",
            severity=Severity.MEDIUM,
            message="No user specified — container runs as root by default",
            file=filepath, service=service_name,
            fix='Add user: "1000:1000" or a non-root user',
        ))
    elif str(service_data.get("user", "")) in ("0", "root", "0:0"):
        result.findings.append(Finding(
            rule_id="CA011",
            severity=Severity.MEDIUM,
            message="Container explicitly runs as root",
            file=filepath, service=service_name,
            line=_find_line(content, "user:", service_name),
            evidence=f"user: {service_data['user']}",
            fix="Run as a non-root user",
        ))

    # CA012: No read-only root filesystem
    if str(service_data.get("read_only", "")).lower() != "true":
        result.findings.append(Finding(
            rule_id="CA012",
            severity=Severity.LOW,
            message="Root filesystem is writable",
            file=filepath, service=service_name,
            fix="Add read_only: true and use tmpfs/volumes for writable paths",
        ))

    # CA013: Ports bound to all interfaces
    ports = service_data.get("ports", [])
    if isinstance(ports, list):
        for port_entry in ports:
            port_str = str(port_entry)
            # Pattern: "8080:80" without bind address (no . before the first colon)
            # vs "127.0.0.1:8080:80" with bind address
            # Simple heuristic: if it has exactly one colon OR starts with a digit
            parts = port_str.split(":")
            if len(parts) == 2:
                # host_port:container_port — bound to 0.0.0.0
                try:
                    int(parts[0].strip().strip('"').strip("'"))
                    result.findings.append(Finding(
                        rule_id="CA013",
                        severity=Severity.MEDIUM,
                        message="Port bound to all interfaces (0.0.0.0)",
                        file=filepath, service=service_name,
                        line=_find_line(content, port_str, service_name),
                        evidence=f"ports: {port_str}",
                        fix='Bind to localhost: "127.0.0.1:' + parts[0].strip() + ':' + parts[1].strip() + '"',
                    ))
                except ValueError:
                    pass

    # CA014: Security-opt missing (no seccomp/AppArmor)
    if "security_opt" not in service_data:
        result.findings.append(Finding(
            rule_id="CA014",
            severity=Severity.INFO,
            message="No security_opt configured (seccomp/AppArmor defaults apply)",
            file=filepath, service=service_name,
            fix="Consider adding security_opt with a custom seccomp profile",
        ))
    else:
        sec_opts = service_data.get("security_opt", [])
        if isinstance(sec_opts, list):
            for opt in sec_opts:
                opt_str = str(opt).lower()
                if "seccomp:unconfined" in opt_str or "seccomp=unconfined" in opt_str:
                    result.findings.append(Finding(
                        rule_id="CA014",
                        severity=Severity.HIGH,
                        message="Seccomp disabled — all syscalls allowed",
                        file=filepath, service=service_name,
                        line=_find_line(content, "seccomp", service_name),
                        evidence=str(opt),
                        fix="Use the default seccomp profile or a custom one",
                    ))
                if "apparmor:unconfined" in opt_str or "apparmor=unconfined" in opt_str:
                    result.findings.append(Finding(
                        rule_id="CA014",
                        severity=Severity.HIGH,
                        message="AppArmor disabled",
                        file=filepath, service=service_name,
                        line=_find_line(content, "apparmor", service_name),
                        evidence=str(opt),
                        fix="Use the default AppArmor profile or a custom one",
                    ))

    # CA015: Restart policy
    restart = str(service_data.get("restart", ""))
    if not restart:
        result.findings.append(Finding(
            rule_id="CA015",
            severity=Severity.INFO,
            message="No restart policy — container won't restart on failure",
            file=filepath, service=service_name,
            fix='Add restart: unless-stopped or restart: on-failure',
        ))


def _scan_compose(filepath: str, content: str, result: ScanResult) -> None:
    """Scan a docker-compose file."""
    data = _parse_compose(content)
    result.files_scanned += 1

    services = data.get("services", {})
    if not isinstance(services, dict):
        return

    for svc_name, svc_data in services.items():
        if not isinstance(svc_data, dict):
            continue
        result.services_found += 1
        _scan_service(svc_name, svc_data, filepath, content, result)


def scan_file(path: Path) -> ScanResult:
    """Scan a docker-compose file."""
    result = ScanResult()

    if not path.is_file():
        result.findings.append(Finding(
            rule_id="CA000",
            severity=Severity.INFO,
            message=f"File not found: {path}",
            file=str(path),
        ))
        return result

    try:
        content = path.read_text(errors="replace")
    except (OSError, PermissionError) as e:
        result.findings.append(Finding(
            rule_id="CA000",
            severity=Severity.INFO,
            message=f"Cannot read file: {e}",
            file=str(path),
        ))
        return result

    _scan_compose(str(path), content, result)
    return result


def scan_directory(path: Path) -> ScanResult:
    """Scan a directory for docker-compose files."""
    result = ScanResult()
    compose_patterns = [
        "docker-compose.yml", "docker-compose.yaml",
        "compose.yml", "compose.yaml",
    ]
    # Also match docker-compose.*.yml variants
    pattern = re.compile(r'^(docker-)?compose[\w.-]*\.ya?ml$', re.I)

    found_files: List[Path] = []
    for item in path.iterdir():
        if item.is_file() and pattern.match(item.name):
            found_files.append(item)

    if not found_files:
        result.findings.append(Finding(
            rule_id="CA000",
            severity=Severity.INFO,
            message=f"No compose files found in {path}",
            file=str(path),
        ))
        return result

    for compose_file in sorted(found_files):
        try:
            content = compose_file.read_text(errors="replace")
        except (OSError, PermissionError):
            continue
        _scan_compose(str(compose_file), content, result)

    return result


# ── Output Formatting ───────────────────────────────────────────────

RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
CYAN = "\033[96m"
GRAY = "\033[90m"
BOLD = "\033[1m"
RESET = "\033[0m"
MAGENTA = "\033[95m"

SEVERITY_COLORS = {
    Severity.CRITICAL: RED, Severity.HIGH: YELLOW,
    Severity.MEDIUM: MAGENTA, Severity.LOW: CYAN, Severity.INFO: GRAY,
}


def _supports_color() -> bool:
    if os.getenv("NO_COLOR"): return False
    if os.getenv("FORCE_COLOR"): return True
    return hasattr(sys.stderr, "isatty") and sys.stderr.isatty()


def format_text(result: ScanResult, verbose: bool = False, color: bool = True) -> str:
    use_color = color and _supports_color()

    def c(code: str, text: str) -> str:
        return f"{code}{text}{RESET}" if use_color else text

    lines: List[str] = []
    grade_color = GREEN if result.grade.startswith("A") else (YELLOW if result.grade in ("B", "C") else RED)
    risk_color = GREEN if result.risk_label == "SAFE" else (YELLOW if result.risk_label in ("LOW", "MODERATE") else RED)

    lines.append(c(BOLD, "composeaudit") + " — Docker Compose Security Audit")
    lines.append("")
    lines.append(f"  Grade: {c(grade_color, c(BOLD, result.grade))}  Risk: {c(risk_color, result.risk_label)} ({result.risk_score}/100)")
    lines.append(f"  Files scanned: {result.files_scanned}  Services found: {result.services_found}")
    lines.append(f"  Findings: {len(result.findings)}")
    lines.append("")

    if not result.findings:
        lines.append(c(GREEN, "  ✓ No security issues found"))
        return "\n".join(lines)

    by_severity: Dict[Severity, List[Finding]] = {}
    for f in result.findings:
        by_severity.setdefault(f.severity, []).append(f)

    for sev in Severity:
        findings = by_severity.get(sev, [])
        if not findings: continue
        if sev == Severity.INFO and not verbose: continue

        sev_color = SEVERITY_COLORS[sev]
        lines.append(c(sev_color, c(BOLD, f"  {sev.value} ({len(findings)})")))

        for f in findings:
            svc_str = f" [{f.service}]" if f.service else ""
            loc = f.file
            if f.line:
                loc += f":{f.line}"
            lines.append(f"    [{f.rule_id}]{svc_str} {f.message}")
            lines.append(f"      {c(GRAY, loc)}")
            if f.evidence:
                lines.append(f"      {c(GRAY, '→ ' + f.evidence)}")
            if f.fix:
                lines.append(f"      {c(CYAN, '⚡ ' + f.fix)}")
            lines.append("")

    return "\n".join(lines)


def format_json(result: ScanResult) -> str:
    data = {
        "grade": result.grade,
        "risk": result.risk_label,
        "score": result.risk_score,
        "files_scanned": result.files_scanned,
        "services_found": result.services_found,
        "findings": [f.to_dict() for f in result.findings],
    }
    return json.dumps(data, indent=2)


# ── Rule Reference ──────────────────────────────────────────────────

RULES = {
    "CA001": ("CRITICAL", "Privileged mode (full host access)"),
    "CA002": ("CRITICAL/HIGH", "Dangerous capabilities (SYS_ADMIN, NET_ADMIN, ALL, etc.)"),
    "CA003": ("CRITICAL/HIGH", "Sensitive host path mounts (Docker socket, /etc, /proc, /sys)"),
    "CA004": ("HIGH", "Host network mode (shared network stack)"),
    "CA005": ("HIGH", "Host PID namespace (can see/signal host processes)"),
    "CA006": ("HIGH", "Host IPC namespace (shared memory with host)"),
    "CA007": ("MEDIUM", "No resource limits (CPU/memory)"),
    "CA008": ("HIGH", "Hardcoded secrets in environment variables"),
    "CA009": ("MEDIUM", "Image without explicit tag or using :latest"),
    "CA010": ("LOW", "No healthcheck configured"),
    "CA011": ("MEDIUM", "Running as root (no user specified)"),
    "CA012": ("LOW", "Writable root filesystem"),
    "CA013": ("MEDIUM", "Ports bound to all interfaces (0.0.0.0)"),
    "CA014": ("HIGH/INFO", "Security options (seccomp/AppArmor disabled or missing)"),
    "CA015": ("INFO", "No restart policy configured"),
}


def format_rules() -> str:
    lines = ["composeaudit rules:", ""]
    for rule_id, (severity, desc) in sorted(RULES.items()):
        lines.append(f"  {rule_id}  [{severity:>14s}]  {desc}")
    return "\n".join(lines)


# ── CLI ─────────────────────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(
        prog="composeaudit",
        description="Docker Compose Security Auditor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  composeaudit                          Scan compose files in current directory
  composeaudit docker-compose.yml       Scan specific file
  composeaudit --json                   JSON output for CI
  composeaudit --rules                  List all rules
""",
    )
    parser.add_argument("path", nargs="?", default=".",
                        help="Compose file or directory to scan (default: .)")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show INFO findings")
    parser.add_argument("--rules", action="store_true", help="List all rules and exit")
    parser.add_argument("--ci", action="store_true",
                        help="CI mode: exit 1 if HIGH+, exit 2 if CRITICAL")
    parser.add_argument("--version", action="version",
                        version=f"composeaudit {__version__}")

    args = parser.parse_args()

    if args.rules:
        print(format_rules())
        return 0

    target = Path(args.path).resolve()

    if target.is_file():
        result = scan_file(target)
    elif target.is_dir():
        result = scan_directory(target)
    else:
        print(f"Error: {target} not found", file=sys.stderr)
        return 1

    if args.json:
        print(format_json(result))
    else:
        print(format_text(result, verbose=args.verbose))

    if args.ci:
        has_critical = any(f.severity == Severity.CRITICAL for f in result.findings)
        has_high = any(f.severity == Severity.HIGH for f in result.findings)
        if has_critical: return 2
        if has_high: return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
