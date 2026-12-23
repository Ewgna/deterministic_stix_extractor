"""Publication-specific parsers. Each exposes ``parse_advisory(html, url) -> ParseResult``."""

from .cisa_csa import ParseError, ParseResult, parse_advisory

__all__ = ["ParseError", "ParseResult", "parse_advisory"]
