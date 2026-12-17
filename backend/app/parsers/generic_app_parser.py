"""Generic application log parser for key=value and bracketed log lines."""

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

_BRACKET_RE = re.compile(r"^\[(?P<ts>[^\]]+)\]\s+\[(?P<level>[A-Za-z]+)\]\s+(?P<msg>.+)$")
_KV_RE = re.compile(r"([a-zA-Z_][a-zA-Z0-9_]*)=(\"[^\"]*\"|\S+)")


class GenericAppParser(BaseLogParser):
    """Parses structured application logs in '[TS] [LEVEL] key=value ...' format."""

    name = "generic_app"
    version = "1.0.0"

    def parse(self, raw_record: Any) -> ParsedRecord:
        if not isinstance(raw_record, str) or not raw_record.strip():
            raise ParserError("INVALID_APP_LOG", "Application log must be a non-empty string")

        line = raw_record.strip()
        match = _BRACKET_RE.match(line)
        if not match:
            raise ParserError(
                "MALFORMED_APP_LOG",
                "Expected '[TIMESTAMP] [LEVEL] message' application log format",
            )

        event_ts = parse_utc_timestamp(match.group("ts"))
        severity = normalize_severity(match.group("level"))
        msg = match.group("msg")

        kv_pairs: dict[str, str] = {}
        for k, v in _KV_RE.findall(msg):
            kv_pairs[k] = v.strip('"')

        return ParsedRecord(
            event_timestamp=event_ts,
            hostname=kv_pairs.get("host") or kv_pairs.get("hostname"),
            source_ip=validate_optional_ip(kv_pairs.get("src_ip") or kv_pairs.get("ip")),
            destination_ip=validate_optional_ip(kv_pairs.get("dst_ip")),
            username=kv_pairs.get("user") or kv_pairs.get("username"),
            event_category=kv_pairs.get("category", "application")[:64],
            event_action=kv_pairs.get("action", "app_event")[:64],
            severity=severity,
            protocol=kv_pairs.get("proto").upper()[:16] if kv_pairs.get("proto") else None,
            raw_event=line,
            parsed_attributes={"message": msg, "fields": kv_pairs},
            parser_name=self.name,
            parser_version=self.version,
        )
