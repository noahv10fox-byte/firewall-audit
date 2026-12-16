# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- Parse iptables-save, `iptables -S`, and `nft list ruleset` exports.
- Report default policies per chain and flag permissive or missing policies for inbound and forward chains.
- Detect accept rules open to any source, ignoring loopback and established/related rules.
- Flag open-all-ports rules and dangerous services exposed to any source.
- JSON report with open rules, findings, default policies, and a summary by severity and rule.
- CLI entry point `firewall-audit`.

[0.1.0]: https://github.com/noahv10fox-byte/firewall-audit/releases/tag/v0.1.0
