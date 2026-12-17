"""Modular parser registry initialization."""

from app.parsers.base import ParsedRecord, ParserError, ParserRegistry
from app.parsers.generic_app_parser import GenericAppParser
from app.parsers.json_parser import JsonLogParser
from app.parsers.linux_auth_parser import LinuxAuthParser
from app.parsers.syslog_parser import SyslogParser
from app.parsers.windows_event_parser import WindowsEventParser


def create_default_registry() -> ParserRegistry:
    """Instantiate and populate the default CyberShield AI parser registry."""
    registry = ParserRegistry()
    registry.register(JsonLogParser())
    registry.register(SyslogParser())
    registry.register(LinuxAuthParser())
    registry.register(WindowsEventParser())
    registry.register(GenericAppParser())
    return registry


parser_registry = create_default_registry()

__all__ = [
    "ParsedRecord",
    "ParserError",
    "ParserRegistry",
    "create_default_registry",
    "parser_registry",
]
