"""Linux authentication log parser (sshd, sudo, PAM)."""

import re
from typing import Any

from app.parsers.base import (
    BaseLogParser,
    ParsedRecord,
    ParserError,
    parse_utc_timestamp,
    validate_optional_ip,
)

_AUTH_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>sshd|sudo|su|login|systemd-logind)(?:\[\d+\])?:\s*"
    r"(?P<msg>.+)$"
)
_SSH_FAIL_RE = re.compile(
    r"Failed\s+(?P<method>\S+)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)
_SSH_ACCEPT_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)
_SUDO_RE = re.compile(r"^(?P<user>\S+)\s*:\s*.*COMMAND=(?P<cmd>.+)$")


class LinuxAuthParser(BaseLogParser):
    """Parses Linux auth.log / secure log lines."""

    name = "linux_auth"
    version = "1.0.0"

    def parse(self, raw_record: Any) -> ParsedRecord:
        if not isinstance(raw_record, str) or not raw_record.strip():
            raise ParserError("INVALID_AUTH_LOG", "Linux auth record must be a non-empty string")

        line = raw_record.strip()
        match = _AUTH_RE.match(line)
        if not match:
            raise ParserError("MALFORMED_AUTH_LOG", "Unrecognized Linux auth log format")

        groups = match.groupdict()
        event_ts = parse_utc_timestamp(" ".join(groups["ts"].split()))
        msg = groups["msg"]
        proc = groups["proc"]

        username = None
        src_ip = None
        action = "auth_event"
        severity = "info"
        protocol = "SSH" if proc == "sshd" else None
        attrs: dict[str, Any] = {"process": proc, "message": msg}

        if m_fail := _SSH_FAIL_RE.search(msg):
            action = "login_failed"
            severity = "medium"
            username = m_fail.group("user")
            src_ip = validate_optional_ip(m_fail.group("ip"))
            attrs["auth_method"] = m_fail.group("method")
            if m_fail.group("port"):
                attrs["source_port"] = int(m_fail.group("port"))
        elif m_ok := _SSH_ACCEPT_RE.search(msg):
            action = "login_success"
            severity = "info"
            username = m_ok.group("user")
            src_ip = validate_optional_ip(m_ok.group("ip"))
            attrs["auth_method"] = m_ok.group("method")
        elif proc == "sudo" and (m_sudo := _SUDO_RE.search(msg)):
            action = "privilege_escalation"
            severity = "low"
            username = m_sudo.group("user")
            attrs["command"] = m_sudo.group("cmd").strip()

        return ParsedRecord(
            event_timestamp=event_ts,
            hostname=groups["host"],
            source_ip=src_ip,
            destination_ip=None,
            username=username,
            event_category="authentication",
            event_action=action,
            severity=severity,
            protocol=protocol,
            raw_event=line,
            parsed_attributes=attrs,
            parser_name=self.name,
            parser_version=self.version,
        )
