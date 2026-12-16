"""Parse iptables-save and nftables rulesets and audit exposure."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from firewall_audit import __version__

SERVICES: dict[str, int] = {
    "ftp": 21,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "dns": 53,
    "domain": 53,
    "http": 80,
    "pop3": 110,
    "ntp": 123,
    "msrpc": 135,
    "netbios-ns": 137,
    "netbios-dgm": 138,
    "netbios-ssn": 139,
    "imap": 143,
    "snmp": 161,
    "ldap": 389,
    "ldaps": 636,
    "https": 443,
    "smb": 445,
    "microsoft-ds": 445,
    "mssql": 1433,
    "oracle": 1521,
    "nfs": 2049,
    "mysql": 3306,
    "rdp": 3389,
    "postgresql": 5432,
    "postgres": 5432,
    "vnc": 5900,
    "redis": 6379,
    "http-alt": 8080,
    "elasticsearch": 9200,
    "memcached": 11211,
    "mongodb": 27017,
}

# port: (service name, severity, protocol)
DANGEROUS_PORTS: dict[int, tuple[str, str, str]] = {
    21: ("ftp", "high", "tcp"),
    22: ("ssh", "medium", "tcp"),
    23: ("telnet", "high", "tcp"),
    25: ("smtp", "medium", "tcp"),
    53: ("dns", "medium", "tcp/udp"),
    135: ("msrpc", "high", "tcp"),
    137: ("netbios-ns", "high", "udp"),
    138: ("netbios-dgm", "high", "udp"),
    139: ("netbios-ssn", "high", "tcp"),
    161: ("snmp", "medium", "udp"),
    389: ("ldap", "medium", "tcp"),
    445: ("smb", "high", "tcp"),
    1433: ("mssql", "high", "tcp"),
    1521: ("oracle", "high", "tcp"),
    2049: ("nfs", "high", "tcp/udp"),
    3306: ("mysql", "high", "tcp"),
    3389: ("rdp", "high", "tcp"),
    5432: ("postgresql", "high", "tcp"),
    5900: ("vnc", "high", "tcp"),
    6379: ("redis", "high", "tcp"),
    9200: ("elasticsearch", "high", "tcp"),
    11211: ("memcached", "high", "tcp"),
    27017: ("mongodb", "high", "tcp"),
}


class InputError(Exception):
    """Raised when the input file or ruleset cannot be processed."""


@dataclass(frozen=True)
class PortRange:
    """Inclusive TCP/UDP port range."""

    start: int
    end: int

    def __str__(self) -> str:
        if self.start == self.end:
            return str(self.start)
        return f"{self.start}-{self.end}"


@dataclass(frozen=True)
class Rule:
    """A normalized firewall rule."""

    chain: str
    action: str
    protocol: str | None
    port_ranges: tuple[PortRange, ...]
    any_source: bool
    loopback: bool
    stateful: bool
    line: str


@dataclass(frozen=True)
class ParsedRuleset:
    """Parsed rules, policies and exposure-relevant chain names."""

    format: str
    policies: dict[str, str]
    chains: list[str]
    rules: list[Rule]
    exposed_chains: frozenset[str]


def _port_number(text: str) -> int | None:
    if not text.isdigit():
        return None
    number = int(text)
    return number if 0 <= number <= 65535 else None


def parse_port(text: str) -> PortRange | None:
    """Parse a single port, service name, or range (``a-b`` or ``a:b``)."""

    token = text.strip().lower()
    if not token:
        return None
    if token in SERVICES:
        port = SERVICES[token]
        return PortRange(port, port)
    if "-" in token or ":" in token:
        separator = "-" if "-" in token else ":"
        start_text, _, end_text = token.partition(separator)
        start = _port_number(start_text)
        end = _port_number(end_text)
        if start is None or end is None or start > end:
            return None
        return PortRange(start, end)
    number = _port_number(token)
    if number is None:
        return None
    return PortRange(number, number)


def _read_values(tokens: list[str], start: int) -> tuple[list[str], int]:
    if start >= len(tokens):
        return [], start
    if tokens[start] == "{":
        values: list[str] = []
        index = start + 1
        while index < len(tokens) and tokens[index] != "}":
            values.extend(part for part in tokens[index].split(",") if part)
            index += 1
        return values, index + 1
    return [part for part in tokens[start].split(",") if part], start + 1


def _parse_iptables_rule(chain: str, tokens: list[str], line: str) -> Rule:
    protocol: str | None = None
    ranges: list[PortRange] = []
    any_source = True
    loopback = False
    stateful = False
    action = ""
    negated = False
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "!":
            negated = True
            index += 1
            continue
        value = tokens[index + 1] if index + 1 < len(tokens) else None
        if token in ("-s", "--source", "--src") and value is not None:
            if value == "!":
                any_source = True
                index += 2
            else:
                any_source = negated or value in ("0.0.0.0/0", "::/0")
                index += 2
        elif token in ("-p", "--protocol") and value is not None:
            lowered = value.lower()
            protocol = None if lowered in ("all", "0") else lowered
            index += 2
        elif (
            token
            in (
                "--dport",
                "--destination-port",
                "--dports",
                "--destination-ports",
                "--ports",
            )
            and value is not None
        ):
            for part in value.split(","):
                parsed = parse_port(part)
                if parsed is not None:
                    ranges.append(parsed)
            index += 2
        elif token in ("-i", "--in-interface") and value is not None:
            if value == "lo" and not negated:
                loopback = True
            index += 2
        elif token in ("-j", "--jump") and value is not None:
            action = value.lower()
            index += 2
        elif token in ("--state", "--ctstate") and value is not None:
            states = {state.strip().lower() for state in value.split(",")}
            if not negated and states & {"established", "related"} and "new" not in states:
                stateful = True
            index += 2
        else:
            index += 1
        negated = False
    return Rule(
        chain=chain,
        action=action,
        protocol=protocol,
        port_ranges=tuple(ranges),
        any_source=any_source,
        loopback=loopback,
        stateful=stateful,
        line=line,
    )


def parse_iptables(text: str) -> ParsedRuleset:
    """Parse iptables-save, ``iptables -S``, or ``ip6tables-save`` output."""

    policies: dict[str, str] = {}
    chains: set[str] = set()
    rules: list[Rule] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("*") or line == "COMMIT":
            continue
        if line.startswith(":"):
            parts = line[1:].split()
            if len(parts) >= 2:
                chain = parts[0].upper()
                policies[chain] = parts[1].upper()
                chains.add(chain)
            continue
        try:
            tokens = shlex.split(line)
        except ValueError:
            continue
        if not tokens:
            continue
        if tokens[0] == "-P" and len(tokens) >= 3:
            chain = tokens[1].upper()
            policies[chain] = tokens[2].upper()
            chains.add(chain)
        elif tokens[0] == "-A" and len(tokens) >= 2:
            chain = tokens[1].upper()
            chains.add(chain)
            rules.append(_parse_iptables_rule(chain, tokens[2:], line))
    return ParsedRuleset(
        format="iptables",
        policies=policies,
        chains=sorted(chains),
        rules=rules,
        exposed_chains=frozenset({"INPUT", "FORWARD"}),
    )


def _parse_nft_rule(line: str, chain: str) -> Rule:
    tokens = line.replace("{", " { ").replace("}", " } ").split()
    protocol: str | None = None
    ranges: list[PortRange] = []
    any_source = True
    loopback = False
    stateful = False
    action = ""
    index = 0
    while index < len(tokens):
        token = tokens[index].lower()
        value = tokens[index + 1] if index + 1 < len(tokens) else None
        if token in ("iif", "iifname") and value is not None:
            if value.strip('"') == "lo" and (index == 0 or tokens[index - 1] != "!="):
                loopback = True
            index += 2
        elif token in ("tcp", "udp", "sctp", "dccp"):
            protocol = token
            if value is not None and value.lower() in ("dport", "dports"):
                values, index = _read_values(tokens, index + 2)
                for item in values:
                    parsed = parse_port(item)
                    if parsed is not None:
                        ranges.append(parsed)
            else:
                index += 1
        elif token in ("saddr", "daddr"):
            negated = value == "!="
            values, index = _read_values(tokens, index + (2 if negated else 1))
            if token == "saddr" and not negated:
                meaningful = [item for item in values if item not in ("0.0.0.0/0", "::/0")]
                if meaningful:
                    any_source = False
        elif token == "ct" and value == "state":
            negated = index + 2 < len(tokens) and tokens[index + 2] == "!="
            values, index = _read_values(tokens, index + (3 if negated else 2))
            states = {item.lower() for item in values}
            if not negated and states & {"established", "related"} and "new" not in states:
                stateful = True
        elif token in ("accept", "drop", "reject", "return", "continue", "queue"):
            action = token
            index += 1
        elif token in ("jump", "goto"):
            action = token
            index += 2
        else:
            index += 1
    return Rule(
        chain=chain,
        action=action,
        protocol=protocol,
        port_ranges=tuple(ranges),
        any_source=any_source,
        loopback=loopback,
        stateful=stateful,
        line=line,
    )


def parse_nftables(text: str) -> ParsedRuleset:
    """Parse ``nft list ruleset`` output."""

    policies: dict[str, str] = {}
    chains: set[str] = set()
    exposed: set[str] = set()
    rules: list[Rule] = []
    depth = 0
    chain_name: str | None = None
    chain_hook: str | None = None
    chain_depth = 0
    pending = ""
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if pending:
            pending = pending + " " + line
            if pending.count("{") <= pending.count("}"):
                if chain_name is not None:
                    rules.append(_parse_nft_rule(pending, (chain_hook or chain_name).upper()))
                pending = ""
            continue
        chain_header = re.match(r"^chain\s+(\S+)\s*\{$", line)
        table_header = re.match(r"^table\s+\S+\s+\S+\s*\{$", line)
        if chain_header:
            chain_name = chain_header.group(1)
            chain_hook = None
            depth += 1
            chain_depth = depth
            chains.add(chain_name.upper())
            continue
        if table_header:
            depth += 1
            continue
        if line == "}":
            if chain_name is not None and depth == chain_depth:
                chain_name = None
                chain_hook = None
            depth -= 1
            continue
        if chain_name is None or depth != chain_depth:
            continue
        hook_match = re.search(r"\bhook\s+(\w+)", line)
        if hook_match:
            chain_hook = hook_match.group(1).lower()
            if chain_hook in ("input", "forward", "output"):
                exposed.add(chain_hook.upper())
        policy_match = re.search(r"\bpolicy\s+(accept|drop|reject)\b", line)
        if policy_match:
            policies[(chain_hook or chain_name).upper()] = policy_match.group(1).upper()
        if line.startswith(("type ", "policy ")):
            continue
        if line.endswith("{") and line.count("{") > line.count("}"):
            pending = line
            continue
        rules.append(_parse_nft_rule(line, (chain_hook or chain_name).upper()))
    return ParsedRuleset(
        format="nftables",
        policies=policies,
        chains=sorted(chains),
        rules=rules,
        exposed_chains=frozenset(exposed & {"INPUT", "FORWARD"}),
    )


def detect_format(text: str) -> str:
    """Detect iptables or nftables ruleset output."""

    if re.search(r"(?m)^\s*(table\s+\S+\s+\S+\s*\{|chain\s+\S+\s*\{)", text):
        return "nftables"
    if re.search(r"(?m)^\s*(\*|:\S+\s+\S+|-P\s|-A\s)", text):
        return "iptables"
    raise InputError(
        "unrecognized firewall ruleset format (expected iptables-save or nft list ruleset output)"
    )


def parse_ruleset(text: str) -> ParsedRuleset:
    """Auto-detect the format and parse the ruleset."""

    if detect_format(text) == "nftables":
        return parse_nftables(text)
    return parse_iptables(text)


def _dangerous_for(rule: Rule) -> list[tuple[int, str, str]]:
    found: list[tuple[int, str, str]] = []
    for port, (service, severity, protocol) in sorted(DANGEROUS_PORTS.items()):
        if rule.protocol is not None and rule.protocol not in protocol.split("/"):
            continue
        if not rule.port_ranges or any(item.start <= port <= item.end for item in rule.port_ranges):
            found.append((port, service, severity))
    return found


def build_report(parsed: ParsedRuleset, *, path: str | None = None) -> dict[str, Any]:
    """Audit policies and open rules and return the JSON report dictionary."""

    findings: list[dict[str, Any]] = []
    open_rules: list[dict[str, Any]] = []

    for chain in sorted(parsed.exposed_chains):
        policy = parsed.policies.get(chain)
        if policy is None and parsed.format == "nftables":
            findings.append(
                {
                    "rule": "permissive_default_policy",
                    "severity": "high",
                    "chain": chain,
                    "detail": f"{chain} chain has no policy line, which defaults to ACCEPT",
                }
            )
        elif policy is None:
            findings.append(
                {
                    "rule": "missing_default_policy",
                    "severity": "medium",
                    "chain": chain,
                    "detail": f"{chain} chain has no default policy in the export",
                }
            )
        elif policy == "ACCEPT":
            findings.append(
                {
                    "rule": "permissive_default_policy",
                    "severity": "high",
                    "chain": chain,
                    "detail": f"{chain} default policy is ACCEPT",
                }
            )

    for rule in parsed.rules:
        if (
            rule.chain not in parsed.exposed_chains
            or rule.action != "accept"
            or not rule.any_source
            or rule.loopback
            or rule.stateful
        ):
            continue
        dangerous = _dangerous_for(rule)
        services = sorted({service for _, service, _ in dangerous})
        open_rules.append(
            {
                "chain": rule.chain,
                "protocol": rule.protocol or "any",
                "ports": [str(item) for item in rule.port_ranges] or ["any"],
                "services": services,
                "line": rule.line,
            }
        )
        if not rule.port_ranges:
            findings.append(
                {
                    "rule": "open_all_ports",
                    "severity": "high",
                    "chain": rule.chain,
                    "protocol": rule.protocol or "any",
                    "detail": f"{rule.chain} accepts all ports from any source",
                    "line": rule.line,
                }
            )
        else:
            ports = ", ".join(str(item) for item in rule.port_ranges)
            findings.append(
                {
                    "rule": "open_to_any_source",
                    "severity": "medium",
                    "chain": rule.chain,
                    "protocol": rule.protocol or "any",
                    "ports": [str(item) for item in rule.port_ranges],
                    "detail": f"{rule.chain} accepts {rule.protocol or 'any'} ports {ports} "
                    "from any source",
                    "line": rule.line,
                }
            )
        for port, service, severity in dangerous:
            findings.append(
                {
                    "rule": "sensitive_service_exposed",
                    "severity": severity,
                    "chain": rule.chain,
                    "port": port,
                    "service": service,
                    "detail": f"{service} (port {port}) is reachable from any source "
                    f"in {rule.chain}",
                    "line": rule.line,
                }
            )

    by_severity = {"high": 0, "medium": 0, "low": 0}
    by_rule: dict[str, int] = {}
    for finding in findings:
        by_severity[finding["severity"]] += 1
        by_rule[finding["rule"]] = by_rule.get(finding["rule"], 0) + 1
    return {
        "tool": "firewall-audit",
        "version": __version__,
        "format": parsed.format,
        "input": {
            "path": path,
            "rules_total": len(parsed.rules),
            "chains": parsed.chains,
        },
        "default_policies": dict(sorted(parsed.policies.items())),
        "open_rules": open_rules,
        "findings": findings,
        "summary": {
            "rules_total": len(parsed.rules),
            "open_rules": len(open_rules),
            "findings": len(findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
        },
    }


def analyze_text(text: str, *, path: str | None = None) -> dict[str, Any]:
    """Parse and audit a ruleset that is already loaded as text."""

    return build_report(parse_ruleset(text), path=path)


def analyze_file(path: Path) -> dict[str, Any]:
    """Read, parse and audit a ruleset file."""

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc
    return analyze_text(text, path=str(path))
