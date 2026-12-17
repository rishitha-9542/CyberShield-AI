"""Structured JSON log parser."""

import json
from typing import Any

from app.parsers.base import (
    BaseLogParser,
    ParsedRecord,
    ParserError,
    normalize_severity,
    parse_utc_timestamp,
    serialize_raw_record,
    validate_optional_ip,
)


class JsonLogParser(BaseLogParser):
    """Parses structured JSON log objects into Common Security Event Schema."""

    name = "json"
    version = "1.0.0"

    def parse(self, raw_record: Any) -> ParsedRecord:
        if isinstance(raw_record, str):
            try:
                data = json.loads(raw_record)
            except json.JSONDecodeError as exc:
                raise ParserError("INVALID_JSON", f"Malformed JSON record: {exc.msg}") from exc
        elif isinstance(raw_record, dict):
            data = raw_record
        else:
            raise ParserError("INVALID_TYPE", "JSON parser expects an object or JSON string")

        if not isinstance(data, dict):
            raise ParserError("INVALID_JSON", "JSON log record must be a JSON object")

        ts_raw = data.get("timestamp") or data.get("event_timestamp") or data.get("@timestamp")
        event_ts = parse_utc_timestamp(ts_raw)

        category = str(data.get("event_category") or data.get("category") or "general").strip()
        action = str(data.get("event_action") or data.get("action") or "observed").strip()
        if not category or not action:
            raise ParserError("MISSING_EVENT_FIELDS", "event_category and event_action required")

        known_keys = {
            "timestamp",
            "event_timestamp",
            "@timestamp",
            "hostname",
            "host",
            "source_ip",
            "src_ip",
            "destination_ip",
            "dst_ip",
            "username",
            "user",
            "event_category",
            "category",
            "event_action",
            "action",
            "severity",
            "level",
            "protocol",
        }
        extra = {k: v for k, v in data.items() if k not in known_keys}

        return ParsedRecord(
            event_timestamp=event_ts,
            hostname=(data.get("hostname") or data.get("host")) or None,
            source_ip=validate_optional_ip(data.get("source_ip") or data.get("src_ip")),
            destination_ip=validate_optional_ip(data.get("destination_ip") or data.get("dst_ip")),
            username=(data.get("username") or data.get("user")) or None,
            event_category=category[:64],
            event_action=action[:64],
            severity=normalize_severity(data.get("severity") or data.get("level")),
            protocol=str(data["protocol"]).upper()[:16] if data.get("protocol") else None,
            raw_event=serialize_raw_record(raw_record),
            parsed_attributes=extra,
            parser_name=self.name,
            parser_version=self.version,
        )
