"""Display configuration - delegates to lib_layered_config.

Thin wrapper around lib_layered_config's Rich-styled display_config,
adding log flush before output to prevent mixing log messages with
configuration display.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, override

import lib_log_rich.runtime
from lib_layered_config import Config
from lib_layered_config import OutputFormat as LibOutputFormat
from lib_layered_config import display_config as _lib_display
from rich.console import Console
from rich.segment import Segment

from fingerprint_machine.adapters.cli.safe_console import spell_unseen_lines
from fingerprint_machine.domain.enums import OutputFormat

if TYPE_CHECKING:
    from collections.abc import Iterable

    from rich.console import ConsoleOptions, RenderableType


class _SpellingConsole(Console):
    """A console that spells out what a terminal would obey, hide or could not encode.

    The library escapes the values it prints, but writes a file's path and a section's name as they
    are, and a directory name can hold an ESC. Only the text of a segment is changed: Rich adds its
    own colour codes after this step.
    """

    @override
    def render(self, renderable: RenderableType, options: ConsoleOptions | None = None) -> Iterable[Segment]:
        for text, style, control in super().render(renderable, options):
            spelled = spell_unseen_lines(text).encode(self.encoding, "backslashreplace").decode(self.encoding)
            yield Segment(spelled, style, control)


def display_config(
    config: Config,
    *,
    output_format: OutputFormat = OutputFormat.HUMAN,
    section: str | None = None,
    console: Console | None = None,
    profile: str | None = None,
) -> None:
    """Display configuration using lib_layered_config's Rich display.

    Flushes any pending log output before displaying to prevent
    mixing log messages with configuration output.

    Args:
        config: Already-loaded layered configuration object to display.
        output_format: Output format: OutputFormat.HUMAN for TOML-like display or
            OutputFormat.JSON for JSON. Defaults to OutputFormat.HUMAN.
        section: Optional section name to display only that section. When None,
            displays all configuration.
        console: Optional Rich Console for output. When None, a console is built that spells out
            control and invisible characters. Primarily useful for testing.
        profile: Optional profile name to include in provenance comments.

    Side Effects:
        Flushes pending log messages before display.
        Writes formatted configuration to stdout.

    Raises:
        ValueError: If a section was requested that doesn't exist.
    """
    if lib_log_rich.runtime.is_initialised():
        lib_log_rich.runtime.flush()

    # Coerced first: an untyped caller passing the plain value "json" gets JSON, not an AttributeError.
    lib_format = LibOutputFormat(OutputFormat(output_format).value)
    _lib_display(
        config,
        output_format=lib_format,
        section=section,
        profile=profile,
        console=console or _SpellingConsole(highlight=False),
    )


__all__ = ["display_config"]
