"""Base parser interfaces, normalized record schema, and parser registry."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import json
from typing import Any


VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}


class ParserError(Exception):
    """Structured error raised when a log record cannot be parsed."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class ParsedRecord:
    """Common normalized security event schema (preserves None for missing fields)."""

    event_timestamp: datetime
    event_category: str
    event_action: str
    severity: str
    raw_event: str
    parser_name: str
    parser_version: str
    hostname: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    username: str | None = None
    protocol: str | None = None
    parsed_attributes: dict[str, Any] = field(default_factory=dict)


def normalize_severity(raw: Any) -> str:
    """Map heterogeneous severity/level strings into standard SOC levels."""
    if raw is None:
        return "info"
    val = str(raw).strip().lower()
    mapping = {
        "emerg": "critical",
        "emergency": "critical",
        "alert": "critical",
        "crit": "critical",
        "critical": "critical",
        "err": "high",
        "error": "high",
        "high": "high",
        "warn": "medium",
        "warning": "medium",
        "medium": "medium",
        "notice": "low",
        "low": "low",
        "info": "info",
        "informational": "info",
        "debug": "info",
    }
    return mapping.get(val, "info")


def parse_utc_timestamp(raw: Any) -> datetime:
    """Parse ISO-8601 or common timestamp strings into UTC-aware datetime."""
    if isinstance(raw, datetime):
        return raw.astimezone(timezone.utc) if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    if not isinstance(raw, str) or not raw.strip():
        raise ParserError("MISSING_TIMESTAMP", "Event timestamp is missing or empty")

    text = raw.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass

    for fmt in ("%Y-%m-%d %H:%M:%S", "%b %d %H:%M:%S"):
        try:
            dt = datetime.strptime(raw.strip(), fmt)
            if fmt == "%b %d %H:%M:%S":
                dt = dt.replace(year=datetime.now(timezone.utc).year)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    raise ParserError("INVALID_TIMESTAMP", f"Unrecognized timestamp format: {raw!r}")


def validate_optional_ip(raw: Any) -> str | None:
    """Return normalized IP string if valid, else None (never invents IPs)."""
    if raw is None or not str(raw).strip():
        return None
    try:
        return str(ipaddress.ip_address(str(raw).strip()))
    except ValueError:
        return None


def serialize_raw_record(record: Any) -> str:
    """Convert raw dict or string record into deterministic string representation."""
    if isinstance(record, str):
        return record
    return json.dumps(record, sort_keys=True, default=str)


class BaseLogParser(ABC):
    """Abstract base class for CyberShield AI log parsers."""

    name: str = "base"
    version: str = "1.0.0"

    @abstractmethod
    def parse(self, raw_record: Any) -> ParsedRecord:
        """Validate, parse, and normalize a single raw log record."""


class ParserRegistry:
    """Registry mapping parser names to parser instances."""

    def __init__(self) -> None:
        self._parsers: dict[str, BaseLogParser] = {}

    def register(self, parser: BaseLogParser) -> None:
        """Register a parser by its unique name."""
        self._parsers[parser.name] = parser

    def get(self, name: str) -> BaseLogParser:
        """Retrieve a registered parser or raise ParserError."""
        parser = self._parsers.get(name)
        if not parser:
            raise ParserError("UNKNOWN_PARSER", f"Parser '{name}' is not registered")
        return parser

    def list_parsers(self) -> list[dict[str, str]]:
        """Return metadata for all registered parsers."""
        return [
            {"name": p.name, "version": p.version}
            for p in sorted(self._parsers.values(), key=lambda x: x.name)
        ]
