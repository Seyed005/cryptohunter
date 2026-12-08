"""Read-only Kali security tool discovery engine."""

from collections.abc import Callable, Iterable
import shutil
from typing import Any

from app.integrations.tool_catalog import TOOL_CATALOG, ToolSpec

WhichLookup = Callable[[str], str | None]


def discover_tools(
    catalog: Iterable[ToolSpec] | None = None,
    which_fn: WhichLookup | None = None,
) -> list[dict[str, Any]]:
    """
    Discover which cataloged security tools are available on the system PATH.

    Performs read-only executable path resolution via ``shutil.which`` (or an
    injected lookup function for testing) without executing external commands.
    """
    tools = TOOL_CATALOG if catalog is None else catalog
    lookup: WhichLookup = shutil.which if which_fn is None else which_fn

    results: list[dict[str, Any]] = []
    for tool in tools:
        raw_path = lookup(tool.executable) if tool.executable else None
        path = raw_path if raw_path else None
        results.append(
            {
                "name": tool.name,
                "category": tool.category,
                "available": path is not None,
                "path": path,
            }
        )
    return results


__all__ = ["WhichLookup", "discover_tools"]
