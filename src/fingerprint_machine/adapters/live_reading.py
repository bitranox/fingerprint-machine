"""Take a reading now: stamp it with this computer's name, the time and this tool's version.

The command line and :func:`fingerprint_machine.read_machine` both take their readings here, so
the two cannot drift apart.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import platform
from typing import TYPE_CHECKING

from .. import __init__conf__
from ..application.collect import Section, collect, default_sections
from .cpuid import CpuidOff

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ..application.machine_ports import MachineSources
    from ..domain.json_types import JsonObject


def read_live(
    sources: MachineSources,
    *,
    label: str | None = None,
    sections: Sequence[Section] | None = None,
    cpuid: bool = True,
) -> JsonObject:
    """Return a reading of the machine behind ``sources``, taken now.

    Args:
        sources: the machine to read.
        label: a name for the reading; the computer name when None or empty.
        sections: the sections to read; all of this OS's sections when None.
        cpuid: False leaves the CPUID section out and never runs CPUID, which needs a page of
            executable memory.

    Returns:
        ``meta``, ``summary`` and one key per section read.
    """
    chosen = default_sections(sources) if sections is None else list(sections)
    if not cpuid:
        # Out of the section list, and a CPU that refuses, so no reader can map executable memory.
        chosen = [section for section in chosen if section != Section.CPUID]
        sources = dataclasses.replace(sources, cpuid=CpuidOff())
    return collect(
        sources,
        label=label or platform.node() or "this machine",
        collected_at=dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        tool_version=__init__conf__.version,
        sections=chosen,
    )


__all__ = ["read_live"]
