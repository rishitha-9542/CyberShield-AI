"""Windows Event Log JSON export parser."""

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

_EVENT_ID_MAP = {
    4624: ("authentication", "logon_success", "info"),
    4625: ("authentication", "logon_failed", "medium"),
    4634: ("authentication", "logoff", "info"),
    4648: ("authentication", "explicit_credential_logon", "low"),
    4672: ("authorization", "special_privileges_assigned", "low"),
    4688: ("process", "process_created", "info"),
    4720: ("account_management", "user_account_created", "medium"),
    4726: ("account_management", "user_account_deleted", "high"),
    7045: ("system", "service_installed", "medium"),
}


class WindowsEventParser(BaseLogParser):
    """Parses exported Windows Security/System Event JSON objects."""

    name = "windows_event"
    version = "1.0.0"

    def parse(self, raw_record: Any) -> ParsedRecord:
        if isinstance(raw_record, str):
            try:
                data = json.loads(raw_record)
            except json.JSONDecodeError as exc:
                raise ParserError(
                    "INVALID_JSON", f"Malformed Windows Event JSON: {exc.msg}"
                ) from exc
        elif isinstance(raw_record, dict):
            data = raw_record
        else:
            raise ParserError("INVALID_TYPE", "Windows event must be a JSON object")

        if not isinstance(data, dict) or "EventID" not in data:
            raise ParserError("MISSING_EVENT_ID", "Windows event requires 'EventID'")

        try:
            event_id = int(data["EventID"])
        except (TypeError, ValueError) as exc:
            raise ParserError("INVALID_EVENT_ID", "EventID must be an integer") from exc

        ts_raw = data.get("TimeCreated") or data.get("timestamp")
        event_ts = parse_utc_timestamp(ts_raw)

        default_cat, default_act, default_sev = _EVENT_ID_MAP.get(
            event_id, ("windows_event", f"event_{event_id}", "info")
        )
        severity = (
            normalize_severity(data["Level"]) if data.get("Level") is not None else default_sev
        )

        return ParsedRecord(
            event_timestamp=event_ts,
            hostname=data.get("Computer") or data.get("hostname") or None,
            source_ip=validate_optional_ip(data.get("IpAddress") or data.get("source_ip")),
            destination_ip=validate_optional_ip(data.get("destination_ip")),
            username=data.get("TargetUserName") or data.get("SubjectUserName") or None,
            event_category=default_cat,
            event_action=default_act,
            severity=severity,
            protocol=None,
            raw_event=serialize_raw_record(raw_record),
            parsed_attributes={
                "event_id": event_id,
                "channel": data.get("Channel"),
                "provider": data.get("ProviderName"),
            },
            parser_name=self.name,
            parser_version=self.version,
        )
