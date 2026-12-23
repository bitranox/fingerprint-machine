"""Domain-specific exceptions for typed error handling at boundaries."""


class ConfigurationError(Exception):
    """Missing, invalid, or incomplete configuration.

    Raised when required configuration values are absent, malformed, or
    logically inconsistent. Typically caught at CLI boundaries to provide
    user-friendly error messages.

    Example:
        >>> from fingerprint_machine.domain.errors import ConfigurationError
        >>> err = ConfigurationError("No configuration profile named 'staging'")
        >>> str(err)
        "No configuration profile named 'staging'"
    """


__all__ = [
    "ConfigurationError",
]
