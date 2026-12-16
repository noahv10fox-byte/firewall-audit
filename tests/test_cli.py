"""Tests for the firewall-audit command line interface."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firewall_audit.cli import main


def test_cli_outputs_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "rules.v4"
    path.write_text(
        "*filter\n"
        ":INPUT ACCEPT [0:0]\n"
        ":FORWARD DROP [0:0]\n"
        "-A INPUT -p tcp --dport 22 -j ACCEPT\n"
        "COMMIT\n",
        encoding="utf-8",
    )
    exit_code = main([str(path)])
    captured = capsys.readouterr()
    assert exit_code == 0
    report = json.loads(captured.out)
    assert report["tool"] == "firewall-audit"
    assert report["format"] == "iptables"
    assert report["default_policies"]["INPUT"] == "ACCEPT"
    assert report["open_rules"][0]["ports"] == ["22"]
    assert report["summary"]["by_severity"]["high"] == 1
    assert report["summary"]["by_severity"]["medium"] == 2


def test_cli_missing_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main([str(tmp_path / "missing.rules")])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert "error: cannot read" in captured.err


def test_cli_bad_format(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "rules.txt"
    path.write_text("not a ruleset\n", encoding="utf-8")
    exit_code = main([str(path)])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "unrecognized firewall ruleset" in captured.err
