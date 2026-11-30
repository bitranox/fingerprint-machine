"""One guarded question: an answer, or the reason there is none, recorded in its place.

Contents:
    * :data:`ANSWER_ERRORS` - what a source may raise instead of answering.
    * :class:`Answer` - a question the source answered, with its value.
    * :class:`Refusal` - a question the source refused, with the reason.
    * :func:`ask` - ask one question, keep the answer and the refusal apart.
    * :func:`guarded` - ask one question, record a refusal as ``{"error": ...}``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from ..domain.machine_errors import SourceError

if TYPE_CHECKING:
    from collections.abc import Callable

    from ..domain.json_types import JsonObject, JsonValue

#: What a guarded question may raise besides SourceError: a missing row, value or key, or a value
#: of the wrong shape. Anything else is a defect in this tool and surfaces.
ANSWER_ERRORS: tuple[type[Exception], ...] = (SourceError, KeyError, IndexError, ValueError, TypeError)


@dataclass(frozen=True, slots=True)
class Answer[T]:
    """A question the source answered.

    Attributes:
        value: what the source answered.
    """

    value: T


@dataclass(frozen=True, slots=True)
class Refusal:
    """A question the source refused, and why.

    Attributes:
        reason: ``"<exception type>: <message>"``, the text a reading records.
    """

    reason: str

    @classmethod
    def of(cls, exc: Exception) -> Refusal:
        """The refusal an exception from :data:`ANSWER_ERRORS` stands for.

        Examples:
            >>> Refusal.of(KeyError("missing")).reason
            "KeyError: 'missing'"
        """
        return cls(f"{type(exc).__name__}: {exc}")

    def as_json(self) -> JsonObject:
        """The refusal as a reading records it in the answer's place.

        Examples:
            >>> Refusal("SourceError: denied").as_json()
            {'error': 'SourceError: denied'}
        """
        return {"error": self.reason}


def ask[T](read: Callable[[], T]) -> Answer[T] | Refusal:
    """Return ``read()`` as an :class:`Answer`, or a :class:`Refusal` when the source refused.

    For a caller that goes on to use the answer: it tells the two apart by type, never by looking
    for an ``error`` key in what came back.

    Examples:
        >>> ask(lambda: 1)
        Answer(value=1)
        >>> ask(lambda: {}["missing"])
        Refusal(reason="KeyError: 'missing'")
    """
    try:
        return Answer(read())
    except ANSWER_ERRORS as exc:
        return Refusal.of(exc)


def guarded(read: Callable[[], JsonValue]) -> JsonValue:
    """Return ``read()``, or ``{"error": "<type>: <message>"}`` when the source refused.

    Examples:
        >>> guarded(lambda: 1)
        1
        >>> guarded(lambda: {}["missing"])
        {'error': "KeyError: 'missing'"}
    """
    found = ask(read)
    return found.value if isinstance(found, Answer) else found.as_json()


__all__ = ["ANSWER_ERRORS", "Answer", "Refusal", "ask", "guarded"]
