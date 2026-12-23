"""Composition root wiring adapters to application ports."""

import sys
from dataclasses import dataclass
from functools import partial
from typing import TYPE_CHECKING

# Lazy, not type-checking only: inspect.signature() evaluates the public annotations.
lazy from collections.abc import Sequence

from ..adapters.config.deploy import deploy_configuration
from ..adapters.config.display import display_config

# Configuration services
from ..adapters.config.loader import get_config, get_default_config_path

# Machine sources
from ..adapters.cpuid import NativeCpuid
from ..adapters.linux.sysfs import SysfsLinuxSource
from ..adapters.live_reading import read_live

# Logging services
from ..adapters.logging.setup import check_logging_config, init_logging
from ..adapters.windows.platform import PwshpyPlatformSource
from ..adapters.windows.registry import LibRegistrySource
from ..application.machine_ports import LinuxSources, MachineSources, WindowsSources
from ..domain.machine_errors import UnsupportedPlatformError
lazy from ..application.collect import Section
lazy from ..domain.json_types import JsonObject

# Static conformance assertions - pyright verifies that each adapter function
# structurally satisfies its corresponding Protocol at type-check time.
if TYPE_CHECKING:
    from collections.abc import Callable

    from ..application.machine_ports import CpuidSource, LinuxSource, PlatformSource, RegistrySource
    from ..application.ports import (
        CheckLoggingConfig,
        DeployConfiguration,
        DisplayConfig,
        GetConfig,
        GetDefaultConfigPath,
        InitLogging,
    )

    _assert_get_config: GetConfig = get_config
    _assert_get_default_config_path: GetDefaultConfigPath = get_default_config_path
    _assert_deploy_configuration: DeployConfiguration = deploy_configuration
    _assert_display_config: DisplayConfig = display_config
    _assert_init_logging: InitLogging = init_logging
    _assert_check_logging_config: CheckLoggingConfig = check_logging_config
    _assert_platform: PlatformSource = PwshpyPlatformSource()
    _assert_registry: RegistrySource = LibRegistrySource()
    _assert_linux: LinuxSource = SysfsLinuxSource()
    _assert_cpuid: CpuidSource = NativeCpuid()


@dataclass(frozen=True, slots=True)
class AppServices:
    """Frozen container holding all application port implementations."""

    get_config: GetConfig
    get_default_config_path: GetDefaultConfigPath
    deploy_configuration: DeployConfiguration
    display_config: DisplayConfig
    init_logging: InitLogging
    check_logging_config: CheckLoggingConfig
    #: Returns the sources of the machine to read; raises UnsupportedPlatformError where none exist.
    machine_sources: Callable[[], MachineSources]


def machine_sources(*, platform: str = sys.platform) -> MachineSources:
    """Return the sources of the machine this runs on: Windows or Linux.

    Args:
        platform: The ``sys.platform`` value to wire for. The default is the running
            interpreter's; a test passes another to reach the refusal on any runner.

    Returns:
        The Windows or Linux sources.

    Raises:
        UnsupportedPlatformError: neither Windows nor Linux; there is nothing this tool can read.
    """
    if platform == "win32":
        return WindowsSources(platform=PwshpyPlatformSource(), registry=LibRegistrySource(), cpuid=NativeCpuid())
    if platform.startswith("linux"):
        return LinuxSources(system=SysfsLinuxSource(), cpuid=NativeCpuid())
    msg = f"reading a machine needs Windows or Linux; this is {platform}. 'compare' works everywhere."
    raise UnsupportedPlatformError(msg)


def read_machine(
    *, label: str | None = None, sections: Sequence[Section] | None = None, cpuid: bool = True
) -> JsonObject:
    """Read the machine this program runs on, as ``fingerprint-machine collect`` does.

    Without administrator or root rights the values that need them are missing or recorded as
    errors; the call itself does not fail for that.

    Args:
        label: a name for the reading; the computer name when None.
        sections: the sections to read; every section of this OS when None. The summary holds
            only what these sections supply.
        cpuid: False leaves the CPUID section out and never runs CPUID, which needs a page of
            executable memory that endpoint security may flag.

    Returns:
        ``meta``, ``summary`` and one key per section read.

    Raises:
        UnsupportedPlatformError: neither Windows nor Linux.
    """
    return read_live(machine_sources(), label=label, sections=sections, cpuid=cpuid)


def build_production(*, platform: str = sys.platform) -> AppServices:
    """Wire production adapters into an AppServices container.

    Args:
        platform: The ``sys.platform`` value whose machine sources to wire (see
            :func:`machine_sources`). The default is the running interpreter's.

    Returns:
        AppServices container with the production adapters.
    """
    return AppServices(
        get_config=get_config,
        get_default_config_path=get_default_config_path,
        deploy_configuration=deploy_configuration,
        display_config=display_config,
        init_logging=init_logging,
        check_logging_config=check_logging_config,
        machine_sources=partial(machine_sources, platform=platform),
    )


def build_testing(*, sources: MachineSources | None = None) -> AppServices:
    """Wire in-memory adapters into an AppServices container.

    Args:
        sources: the machine collect and check read; None gives a machine that answers
            nothing (every question records an error).

    Returns:
        AppServices container with in-memory adapters.
    """
    from ..adapters.fixture import FixtureSources  # noqa: PLC0415 - deferred: keeps test doubles out of the production import path
    from ..adapters.memory import (  # noqa: PLC0415 - deferred: keeps in-memory test doubles out of the production import path
        check_logging_config_in_memory,
        deploy_configuration_in_memory,
        display_config_in_memory,
        get_config_in_memory,
        get_default_config_path_in_memory,
        init_logging_in_memory,
    )

    if sources is None:
        empty = FixtureSources({})
        sources = WindowsSources(platform=empty, registry=empty, cpuid=empty)
    machine = sources
    return AppServices(
        get_config=get_config_in_memory,
        get_default_config_path=get_default_config_path_in_memory,
        deploy_configuration=deploy_configuration_in_memory,
        display_config=display_config_in_memory,
        init_logging=init_logging_in_memory,
        check_logging_config=check_logging_config_in_memory,
        machine_sources=lambda: machine,
    )


__all__ = [
    "AppServices",
    "build_production",
    "build_testing",
    "check_logging_config",
    "deploy_configuration",
    "display_config",
    "get_config",
    "get_default_config_path",
    "init_logging",
    "machine_sources",
    "read_machine",
]
