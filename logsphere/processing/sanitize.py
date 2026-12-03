"""Make hostile JSON safe to redact and store, without ever cutting a string short.

Cutting before redaction could leave half a secret that no pattern recognizes, so
anything over a limit here is replaced as a whole. Truncation happens afterwards.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable, Sequence
from typing import Any

TRUNCATED = "[TRUNCATED]"
MAX_JSON_DEPTH = 16
MAX_NODES = 5000
# Characters of keys and strings accepted from one event.
MAX_TOTAL_CHARS = 131_072
# Separate allowance for the values that become canonical fields, so that bulky
# other content cannot push them out.
RESERVED_NODES = 500

_UNSAFE_CHARS = re.compile("[\x00\ud800-\udfff]")


def clean_text(text: str, *, is_key: bool = False) -> str:
    """Replace NUL and lone surrogates. Nothing else is changed or cut.

    Long unbroken runs used to be replaced here because the shared redaction was
    quadratic on them. It is linear now (measured in tests/processing/test_sanitize.py:
    128 KiB of any hostile pattern takes about 0.1 s), and MAX_TOTAL_CHARS already
    bounds the work and the memory per event. is_key is kept for callers.
    """
    return _UNSAFE_CHARS.sub("�", text)


class _Budget:
    def __init__(self, nodes: int = MAX_NODES) -> None:
        self.nodes = nodes
        self.chars = MAX_TOTAL_CHARS
        self.truncated = False

    def text(self, value: str, *, is_key: bool = False) -> str | None:
        if len(value) > self.chars:
            self.truncated = True
            return None
        self.chars -= len(value)
        cleaned = clean_text(value, is_key=is_key)
        if len(cleaned) < len(value):
            self.truncated = True
        return cleaned


# Which keys (list indices as text) lead to reserved values: {"a": {"b": {}}}.
PathTree = dict[str, "PathTree"]


def path_tree(paths: Iterable[str]) -> PathTree:
    """Each path both as a literal key and as a dotted walk through the data."""
    tree: PathTree = {}
    for path in paths:
        tree.setdefault(path, {})
        node = tree
        for part in path.split("."):
            node = node.setdefault(part, {})
    return tree


class _Walker:
    def __init__(self) -> None:
        self.budget = _Budget()
        self.reserved = _Budget(RESERVED_NODES)

    @property
    def truncated(self) -> bool:
        return self.budget.truncated or self.reserved.truncated

    def walk(self, value: Any, budget: _Budget, depth: int, wanted: PathTree) -> Any:
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, str):
            cleaned = budget.text(value)
            return TRUNCATED if cleaned is None else str(cleaned)
        if isinstance(value, int):
            if -(2**63) <= value < 2**63:
                return int(value)
            # Stores hold 64 bit integers; larger ones keep their digits as text.
            if value.bit_length() > 4096:
                budget.truncated = True
                return TRUNCATED
            return str(int(value))
        if isinstance(value, float):
            if math.isfinite(value):
                return float(value)
            return "NaN" if math.isnan(value) else ("Infinity" if value > 0 else "-Infinity")
        if isinstance(value, (dict, list, tuple)):
            if depth >= MAX_JSON_DEPTH:
                budget.truncated = True
                return TRUNCATED
            if isinstance(value, dict):
                return self._object(value, depth, wanted)
            return self._array(value, depth, wanted)
        budget.truncated = True
        return "[UNSUPPORTED]"

    def _reserved_first(
        self, found: Iterable[tuple[Any, Any, PathTree]], depth: int
    ) -> dict[Any, tuple[_Budget, Any]]:
        """Handle the values on reserved paths before anything else spends budget.

        Scalars and the containers leading to them are charged to the reserve; what
        else those containers hold comes out of the general budget.
        """
        done: dict[Any, tuple[_Budget, Any]] = {}
        for key, item, below in found:
            container = isinstance(item, (dict, list, tuple))
            if container and not below:
                continue  # cannot become a canonical field
            if self.reserved.nodes <= 0:
                break
            self.reserved.nodes -= 1
            spend = self.budget if container else self.reserved
            done[key] = (self.reserved, self.walk(item, spend, depth + 1, below))
        return done

    def _object(self, value: dict[Any, Any], depth: int, wanted: PathTree) -> dict[str, Any]:
        done = self._reserved_first(
            ((key, value[key], below) for key, below in wanted.items() if key in value), depth
        )
        result: dict[str, Any] = {}
        waiting = len(done)
        for key, item in value.items():
            if key in done:
                waiting -= 1
                budget, item = done[key]
            else:
                budget = self.budget
                if budget.nodes <= 0:
                    budget.truncated = True
                    if not waiting:
                        break
                    continue
                budget.nodes -= 1
            name = budget.text(key if isinstance(key, str) else type(key).__name__, is_key=True)
            if name is None:
                continue  # a value without its key could not be redacted by name
            result[name] = item if key in done else self.walk(item, budget, depth + 1, {})
        return result

    def _array(self, value: Sequence[Any], depth: int, wanted: PathTree) -> list[Any]:
        indices = sorted(
            (int(key), below)
            for key, below in wanted.items()
            if len(key) < 10 and key.isascii() and key.isdigit() and int(key) < len(value)
        )
        done = self._reserved_first(((i, value[i], below) for i, below in indices), depth)
        last = max(done, default=-1)
        items: list[Any] = []
        for index, item in enumerate(value):
            if index in done:
                items.append(done[index][1])
            elif self.budget.nodes > 0:
                self.budget.nodes -= 1
                items.append(self.walk(item, self.budget, depth + 1, {}))
            else:
                self.budget.truncated = True
                if index > last:
                    break
                items.append(TRUNCATED)  # keeps the positions of later reserved items
        return items


def sanitize(data: Any, reserved: PathTree | None = None) -> tuple[dict[str, Any], bool]:
    """Return a bounded, JSON safe copy and whether anything was dropped.

    Values on a reserved path have an allowance of their own.
    """
    walker = _Walker()
    result = walker.walk(data, walker.budget, 0, reserved or {})
    if not isinstance(result, dict):
        return {}, True
    return result, walker.truncated
