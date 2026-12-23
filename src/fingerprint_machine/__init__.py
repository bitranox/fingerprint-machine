"""Public API: read this machine, save and load readings, compare them.

``docs/library.md`` describes every name with examples. Everything else in the package is
internal and may change in any release.
"""

from __future__ import annotations

from .__init__conf__ import print_info
from .application.collect import Section
from .application.readings import ComparisonResult, check, compare_files, load_reading, save_json
from .composition import get_config, read_machine
from .domain.machine_errors import NotAReadingError, UnsupportedPlatformError
from .domain.summary_model import (
    CpuSummary,
    DiskSummary,
    GraphicsCardSummary,
    MemorySummary,
    MonitorSummary,
    NicSummary,
    OsSummary,
    ScsiControllerSummary,
    SecuritySummary,
    Summary,
    SystemSummary,
    WindowsSummary,
)
from .domain.summary_reader import typed_summary

__all__ = [
    "ComparisonResult",
    "CpuSummary",
    "DiskSummary",
    "GraphicsCardSummary",
    "MemorySummary",
    "MonitorSummary",
    "NicSummary",
    "NotAReadingError",
    "OsSummary",
    "ScsiControllerSummary",
    "Section",
    "SecuritySummary",
    "Summary",
    "SystemSummary",
    "UnsupportedPlatformError",
    "WindowsSummary",
    "check",
    "compare_files",
    "get_config",
    "load_reading",
    "print_info",
    "read_machine",
    "save_json",
    "typed_summary",
]
