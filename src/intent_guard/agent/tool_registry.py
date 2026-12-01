from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class ToolDefinition:
    """A tool explicitly registered for agent use."""

    name: str
    function: Callable[..., Any]
    description: str = ""


class ToolRegistry:
    """Stores explicitly approved tool functions by name."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolDefinition] = {}

    def register(
        self,
        name: str,
        function: Callable[..., Any],
        description: str = "",
    ) -> None:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Tool name must be a non-empty string.")

        if not callable(function):
            raise TypeError("Tool function must be callable.")

        name = name.strip()

        if name in self._tools:
            raise ValueError(f"Tool '{name}' is already registered.")

        self._tools[name] = ToolDefinition(
            name=name,
            function=function,
            description=description,
        )

    def get(self, name: str) -> ToolDefinition:
        """Return a registered tool; never resolve arbitrary functions."""
        try:
            return self._tools[name]
        except KeyError:
            raise KeyError(f"Tool '{name}' is not registered.") from None

    def contains(self, name: str) -> bool:
        return name in self._tools

    def list_tools(self) -> list[str]:
        return sorted(self._tools.keys())
