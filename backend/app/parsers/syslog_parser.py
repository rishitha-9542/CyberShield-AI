"""RFC 3164 / RFC 5424 Syslog parser."""

import re
from typing import Any

from app.parsers.base import (
    BaseLogParser,
    ParsedRecord,
    ParserError,
    normalize_severity,
    parse_utc_timestamp,
    validate_optional_ip,
)

_RFC3164_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?"
    r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<prog>[a-zA-Z0-9_.-]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<msg>.+)$"
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

_PRI_SEVERITY = {
    0: "critical",
    1: "critical",
    2: "critical",
    3: "high",
    4: "medium",
    5: "low",
    6: "info",
    7: "info",
}


class SyslogParser(BaseLogParser):
    """Parses standard RFC 3164 syslog lines."""

    name = "syslog"
    version = "1.0.0"

    def parse(self, raw_record: Any) -> ParsedRecord:
        if not isinstance(raw_record, str) or not raw_record.strip():
            raise ParserError("INVALID_SYSLOG", "Syslog record must be a non-empty string")

        line = raw_record.strip()
        match = _RFC3164_RE.match(line)
        if not match:
            raise ParserError("MALFORMED_SYSLOG", "Line does not match RFC 3164 syslog format")

        groups = match.groupdict()
        event_ts = parse_utc_timestamp(" ".join(groups["ts"].split()))

        severity = "info"
        if groups.get("pri") is not None:
            sev_num = int(groups["pri"]) % 8
            severity = _PRI_SEVERITY.get(sev_num, "info")
        elif "error" in groups["msg"].lower() or "fail" in groups["msg"].lower():
            severity = normalize_severity("error")

        ips = _IP_RE.findall(groups["msg"])
        src_ip = validate_optional_ip(ips[0]) if ips else None

        return ParsedRecord(
            event_timestamp=event_ts,
            hostname=groups["host"],
            source_ip=src_ip,
            destination_ip=None,
            username=None,
            event_category="system",
            event_action=groups["prog"][:64],
            severity=severity,
            protocol=None,
            raw_event=line,
            parsed_attributes={
                "program": groups["prog"],
                "pid": groups["pid"],
                "message": groups["msg"],
            },
            parser_name=self.name,
            parser_version=self.version,
        )
