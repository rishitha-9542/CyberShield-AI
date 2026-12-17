"""Unit tests for the modular parser registry and all 5 log parsers."""

import pytest

from app.parsers import ParserError, parser_registry


def test_registry_lists_all_five_parsers():
    """All 5 required parsers are registered."""
    names = {p["name"] for p in parser_registry.list_parsers()}
    assert names == {"generic_app", "json", "linux_auth", "syslog", "windows_event"}
    with pytest.raises(ParserError):
        parser_registry.get("nonexistent")


def test_json_parser_preserves_none_and_normalizes():
    """JSON parser extracts fields and preserves None for missing attributes."""
    parser = parser_registry.get("json")
    rec = parser.parse(
        {
            "timestamp": "2026-12-17T10:00:00Z",
            "hostname": "web-01",
            "source_ip": "192.0.2.10",
            "event_category": "network",
            "event_action": "connection_blocked",
            "severity": "warn",
            "protocol": "tcp",
            "rule_id": "FW-101",
        }
    )
    assert rec.hostname == "web-01"
    assert rec.source_ip == "192.0.2.10"
    assert rec.destination_ip is None
    assert rec.username is None
    assert rec.severity == "medium"
    assert rec.protocol == "TCP"
    assert rec.parsed_attributes["rule_id"] == "FW-101"

    with pytest.raises(ParserError):
        parser.parse("{bad json")


def test_syslog_parser_valid_and_malformed():
    """Syslog parser extracts PRI severity, host, program, and IP."""
    parser = parser_registry.get("syslog")
    rec = parser.parse("<34>Dec 17 10:15:00 fw-01 kernel: Dropped packet from 198.51.100.22")
    assert rec.hostname == "fw-01"
    assert rec.source_ip == "198.51.100.22"
    assert rec.event_action == "kernel"
    assert rec.severity == "critical"

    with pytest.raises(ParserError):
        parser.parse("not a valid syslog line")


def test_linux_auth_parser_ssh_fail_and_sudo():
    """LinuxAuthParser handles sshd failures and sudo commands."""
    parser = parser_registry.get("linux_auth")
    fail = parser.parse(
        "Dec 17 11:00:00 bastion-01 sshd[1234]: Failed password for invalid user admin "
        "from 203.0.113.5 port 51234 ssh2"
    )
    assert fail.event_action == "login_failed"
    assert fail.username == "admin"
    assert fail.source_ip == "203.0.113.5"
    assert fail.severity == "medium"

    sudo = parser.parse(
        "Dec 17 11:05:00 bastion-01 sudo[99]: alice : TTY=pts/0 ; COMMAND=/usr/bin/systemctl status"
    )
    assert sudo.event_action == "privilege_escalation"
    assert sudo.username == "alice"

    with pytest.raises(ParserError):
        parser.parse("bad auth line")


def test_windows_event_parser():
    """WindowsEventParser maps EventID 4625 and rejects missing EventID."""
    parser = parser_registry.get("windows_event")
    rec = parser.parse(
        {
            "EventID": 4625,
            "TimeCreated": "2026-12-17T12:00:00Z",
            "Computer": "DC-01.corp.local",
            "TargetUserName": "svc_backup",
            "IpAddress": "10.10.5.42",
        }
    )
    assert rec.event_category == "authentication"
    assert rec.event_action == "logon_failed"
    assert rec.severity == "medium"
    assert rec.username == "svc_backup"
    assert rec.source_ip == "10.10.5.42"

    with pytest.raises(ParserError):
        parser.parse({"Computer": "DC-01"})


def test_generic_app_parser():
    """GenericAppParser extracts bracketed timestamp, level, and kv fields."""
    parser = parser_registry.get("generic_app")
    rec = parser.parse(
        "[2026-12-17T12:30:00Z] [ERROR] host=api-01 user=bob "
        "src_ip=192.0.2.99 action=token_rejected"
    )
    assert rec.severity == "high"
    assert rec.hostname == "api-01"
    assert rec.username == "bob"
    assert rec.source_ip == "192.0.2.99"
    assert rec.event_action == "token_rejected"

    with pytest.raises(ParserError):
        parser.parse("unformatted plain text")
