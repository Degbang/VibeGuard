"""Shared safe literal text for pipeline diagnostics and Layer 5 display."""

from unicodedata import category

from rich.text import Text


def escape_controls(value: str) -> str:
    """Represent control/format characters visibly without terminal interpretation."""
    return "".join(ascii(char)[1:-1] if category(char).startswith("C") else char for char in value)


def literal_text(value: str) -> Text:
    """Render untrusted text without Rich markup, ANSI controls or bidi formatting."""
    return Text(escape_controls(value))
