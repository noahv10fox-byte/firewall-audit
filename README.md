# firewall-audit

`firewall-audit` is a small offline Python tool that audits exported iptables
or nftables rules. It reports default chain policies, accept rules open to any
source, and dangerous services exposed to everyone. Version **0.1.0**.

It is defensive and analytical: it reads a local ruleset file, never contacts
the network, never changes firewall state, and never modifies its input.

## What it does

- Detects the ruleset format automatically:
  - **iptables**: `iptables-save` / `ip6tables-save` output (`*filter`,
    `:INPUT DROP [0:0]`, `-A INPUT ...`) or `iptables -S` output (`-P`, `-A`).
  - **nftables**: `nft list ruleset` output (`table inet filter {`,
    `chain input {`, `type filter hook input ...`, rules, `policy`).
- Collects default policies per chain.
- For chains that face inbound or forwarded traffic (`INPUT`/`FORWARD` for
  iptables; base chains with `hook input` or `hook forward` for nftables):
  - Flags an `ACCEPT` (or missing nftables) default policy as
    `permissive_default_policy` (high).
  - Flags a missing iptables policy as `missing_default_policy` (medium).
  - Flags accept rules that are reachable from any source and are not limited
    to loopback or established/related return traffic:
    - `open_all_ports` (high) when the rule accepts a whole protocol or all
      traffic without a destination port.
    - `open_to_any_source` (medium) when specific ports are accepted.
    - `sensitive_service_exposed` (high or medium) for each dangerous service
      covered by the rule.
- Understands `-s` source matching (including `!` negation), `-i lo`, `-p`,
  `--dport`, `--dports`, multiport lists, port ranges (`a:b`), `--state` and
  `--ctstate` established/related rules, and nft `saddr`, `daddr`, `dport`
  sets, `iif "lo"`, `ct state`, `counter`, `log`, and verdicts.
- Prints a JSON report with format, chain list, policies, the open rules, the
  findings, and a summary by severity and rule name.

### Dangerous services

| Port | Service | Severity | Protocol |
| --- | --- | --- | --- |
| 21 | ftp | high | tcp |
| 22 | ssh | medium | tcp |
| 23 | telnet | high | tcp |
| 25 | smtp | medium | tcp |
| 53 | dns | medium | tcp/udp |
| 135 | msrpc | high | tcp |
| 137, 138 | netbios | high | udp |
| 139 | netbios-ssn | high | tcp |
| 161 | snmp | medium | udp |
| 389 | ldap | medium | tcp |
| 445 | smb | high | tcp |
| 1433 | mssql | high | tcp |
| 1521 | oracle | high | tcp |
| 2049 | nfs | high | tcp/udp |
| 3306 | mysql | high | tcp |
| 3389 | rdp | high | tcp |
| 5432 | postgresql | high | tcp |
| 5900 | vnc | high | tcp |
| 6379 | redis | high | tcp |
| 9200 | elasticsearch | high | tcp |
| 11211 | memcached | high | tcp |
| 27017 | mongodb | high | tcp |

The table is defined in `src/firewall_audit/audit.py` (`DANGEROUS_PORTS`).

## Install

Python 3.10 or newer is required. The runtime has no third-party dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
sudo iptables-save > rules.v4
firewall-audit rules.v4

sudo nft list ruleset > rules.nft
firewall-audit rules.nft

python -m firewall_audit rules.v4
```

There are no filter flags: the report lists every finding. Exit codes: `0` when
the report is written, `2` when the file cannot be read or the export format is
not recognized. The report goes to stdout as JSON; errors go to stderr.

### Real output example

Input `rules.v4` was an `iptables-save` export with `INPUT` and `FORWARD`
policies set to `DROP`, `OUTPUT` set to `ACCEPT`, loopback and
established/related accepts, SSH limited to `10.0.0.0/8`, web ports open to
everyone, and RDP and MySQL open to everyone.

Command:

```bash
firewall-audit rules.v4
```

Real output:

```json
{
  "tool": "firewall-audit",
  "version": "0.1.0",
  "format": "iptables",
  "input": {
    "path": "rules.v4",
    "rules_total": 6,
    "chains": [
      "FORWARD",
      "INPUT",
      "OUTPUT"
    ]
  },
  "default_policies": {
    "FORWARD": "DROP",
    "INPUT": "DROP",
    "OUTPUT": "ACCEPT"
  },
  "open_rules": [
    {
      "chain": "INPUT",
      "protocol": "tcp",
      "ports": [
        "80",
        "443"
      ],
      "services": [],
      "line": "-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT"
    },
    {
      "chain": "INPUT",
      "protocol": "tcp",
      "ports": [
        "3389"
      ],
      "services": [
        "rdp"
      ],
      "line": "-A INPUT -p tcp --dport 3389 -j ACCEPT"
    },
    {
      "chain": "INPUT",
      "protocol": "tcp",
      "ports": [
        "3306"
      ],
      "services": [
        "mysql"
      ],
      "line": "-A INPUT -p tcp --dport 3306 -j ACCEPT"
    }
  ],
  "findings": [
    {
      "rule": "open_to_any_source",
      "severity": "medium",
      "chain": "INPUT",
      "protocol": "tcp",
      "ports": [
        "80",
        "443"
      ],
      "detail": "INPUT accepts tcp ports 80, 443 from any source",
      "line": "-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT"
    },
    {
      "rule": "open_to_any_source",
      "severity": "medium",
      "chain": "INPUT",
      "protocol": "tcp",
      "ports": [
        "3389"
      ],
      "detail": "INPUT accepts tcp ports 3389 from any source",
      "line": "-A INPUT -p tcp --dport 3389 -j ACCEPT"
    },
    {
      "rule": "sensitive_service_exposed",
      "severity": "high",
      "chain": "INPUT",
      "port": 3389,
      "service": "rdp",
      "detail": "rdp (port 3389) is reachable from any source in INPUT",
      "line": "-A INPUT -p tcp --dport 3389 -j ACCEPT"
    },
    {
      "rule": "open_to_any_source",
      "severity": "medium",
      "chain": "INPUT",
      "protocol": "tcp",
      "ports": [
        "3306"
      ],
      "detail": "INPUT accepts tcp ports 3306 from any source",
      "line": "-A INPUT -p tcp --dport 3306 -j ACCEPT"
    },
    {
      "rule": "sensitive_service_exposed",
      "severity": "high",
      "chain": "INPUT",
      "port": 3306,
      "service": "mysql",
      "detail": "mysql (port 3306) is reachable from any source in INPUT",
      "line": "-A INPUT -p tcp --dport 3306 -j ACCEPT"
    }
  ],
  "summary": {
    "rules_total": 6,
    "open_rules": 3,
    "findings": 5,
    "by_severity": {
      "high": 2,
      "medium": 3,
      "low": 0
    },
    "by_rule": {
      "open_to_any_source": 3,
      "sensitive_service_exposed": 2
    }
  }
}
```

## Development and tests

```bash
python -m pytest
ruff check .
ruff format --check .
mypy src
```

The tests cover port and range parsing, format detection, iptables and nftables
parsing, policies (accept, drop, reject, missing), source restrictions,
negation, loopback and stateful exclusions, port sets, protocol mismatches,
all-ports rules, hook-based chain naming, errors, and CLI output. CI runs
Python 3.10, 3.11, and 3.12 with coverage gating at 85%.

## Honest limits

- This is a static audit of exported text, not a live firewall query. It does
  not read kernel state; run `iptables-save` or `nft list ruleset` yourself.
- Legacy `iptables -L -n -v` table listings and `iptables-legacy` formatted
  policy counters are not parsed. Use `iptables-save` or `iptables -S`.
- The parser is rule-line oriented. It does not evaluate rule order, shadowing,
  NAT, jumps into custom chains, interfaces other than loopback, or whether a
  later `DROP` makes an earlier accept unreachable. It also does not audit
  nftables sets used inside rules beyond simple saddr/daddr checks.
- A service matched inside a wide port range (for example `1:65535`) is
  reported as exposed because the range includes it.
- "Open to any source" means the rule text has no positive source match. Rules
  that depend on external interfaces, ipsets, or negated sources are treated
  as open to everyone, which is conservative.
- The dangerous-service table is a small static list; it has no service
  fingerprinting and does not know which ports actually listen on the host.
- Output policy (`OUTPUT`) is listed in `default_policies` but not flagged as a
  finding, because permissive outbound defaults are common.
