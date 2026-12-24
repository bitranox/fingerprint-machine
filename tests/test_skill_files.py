"""The shipped Claude Code skill and its plugin manifests match the package they describe."""

import ast
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

import fingerprint_machine
from fingerprint_machine import __init__conf__
from fingerprint_machine.adapters.cli.root import cli

if TYPE_CHECKING:
    import click

ROOT = Path(__file__).resolve().parent.parent
NAME = "fingerprint-machine"
SKILL = ROOT / "skills" / NAME / "SKILL.md"
PLUGIN = ROOT / ".claude-plugin" / "plugin.json"
MARKETPLACE = ROOT / ".claude-plugin" / "marketplace.json"
MAX_DESCRIPTION = 1024

# The three ways the skill starts the tool, then the command and the rest of that shell command.
_INVOCATION = re.compile(
    rf"(?:(?<![/\w-]){NAME}|\"\$FP\"|\"\$\(command -v {NAME}\)\") ([a-z]+)\b((?:(?!&&)[^`\n])*)",
)
_OPTION = re.compile(r"(?<![\w-])--[a-z][a-z-]*")
_CODE_SPAN = re.compile(r"`([^`\n]+)`")
_PYTHON_BLOCK = re.compile(r"^```python\n(.*?)^```$", re.MULTILINE | re.DOTALL)
_UV_OPTIONS = {
    "--exclude-newer",
    "--exclude-newer-package",
    "--managed-python",
    "--python",
    "--compile-bytecode",
    "--from",
}


def _text() -> str:
    return SKILL.read_text(encoding="utf-8")


def _front_matter() -> dict[str, str]:
    """The front matter's plain ``key: value`` lines; anything YAML reads differently is refused."""
    opening, header, _body = _text().split("---\n", 2)
    assert opening == ""
    fields: dict[str, str] = {}
    for line in header.splitlines():
        key, separator, value = line.partition(": ")
        assert separator, f"not a key: value line: {line!r}"
        assert ": " not in value, f"YAML refuses a plain value holding ': ' in {key}"
        assert " #" not in value, f"YAML reads a comment in {key}"
        assert value[:1].isalnum(), f"{key} does not start a plain YAML value"
        fields[key] = value
    return fields


def _manifest(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _options(command: click.Command) -> set[str]:
    names = {name for param in command.params for name in (*param.opts, *param.secondary_opts)}
    return names | {"--help"}


def _invocations() -> list[tuple[str, list[str]]]:
    return [(found[1], _OPTION.findall(found[2])) for found in _INVOCATION.finditer(_text())]


def _library_imports() -> list[str]:
    names: list[str] = []
    for block in _PYTHON_BLOCK.findall(_text()):
        for node in ast.walk(ast.parse(block)):
            if isinstance(node, ast.ImportFrom) and node.module == "fingerprint_machine":
                names.extend(alias.name for alias in node.names)
    return names


@pytest.mark.os_agnostic
def test_front_matter_names_the_skill_and_fits_the_description_limit() -> None:
    fields = _front_matter()
    assert set(fields) == {"name", "description"}
    assert fields["name"] == NAME == SKILL.parent.name
    assert fields["description"].startswith("Use when ")
    assert len(fields["description"]) <= MAX_DESCRIPTION


@pytest.mark.os_agnostic
def test_both_manifests_name_the_plugin_at_the_package_version() -> None:
    plugin, marketplace = _manifest(PLUGIN), _manifest(MARKETPLACE)
    assert plugin["name"] == NAME
    assert plugin["version"] == __init__conf__.version
    assert [(entry["name"], entry["source"]) for entry in marketplace["plugins"]] == [(NAME, ".")]


@pytest.mark.os_agnostic
def test_every_command_line_in_the_skill_uses_options_its_command_has() -> None:
    invocations = _invocations()
    assert {command for command, _ in invocations} == {"collect", "compare", "check"}
    assert sum(len(options) for _, options in invocations) >= 8
    wrong = [
        (command, option)
        for command, options in invocations
        for option in options
        if option not in _options(cli.commands[command])
    ]
    assert wrong == []


@pytest.mark.os_agnostic
def test_every_option_named_in_prose_exists() -> None:
    known = _options(cli).union(*(_options(command) for command in cli.commands.values())) | _UV_OPTIONS
    named = {option for span in _CODE_SPAN.findall(_text()) for option in _OPTION.findall(span)}
    assert {"--section", "--no-cpuid", "--json-bare", "--save"} <= named
    assert named - known == set()


@pytest.mark.os_agnostic
def test_every_name_the_python_examples_import_is_public() -> None:
    imported = _library_imports()
    assert "read_machine" in imported
    assert set(imported) - set(fingerprint_machine.__all__) == set()
