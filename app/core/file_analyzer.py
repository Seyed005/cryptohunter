from pathlib import Path

from app.analyzer.analyzer import analyze
from app.core.multi_path_solver import solve_paths
from app.extractors.string_extractor import extract_strings
from app.flagfinder.flag_finder import find_flags


def _select_best_layers(paths: list[dict]) -> list[dict]:
    """Select the most informative path steps for display and summary."""
    flag_paths = [path for path in paths if path["flags"]]
    if flag_paths:
        best = min(flag_paths, key=lambda path: len(path["steps"]))
        if best["steps"]:
            return best["steps"]
        return [{
            "depth": 0,
            "input": best["final_value"],
            "encoding": None,
            "output": best["final_value"],
            "score": 100.0,
            "flags": best["flags"],
        }]

    non_empty = [path for path in paths if path["steps"]]
    if not non_empty:
        return []

    best = max(
        non_empty,
        key=lambda path: (path["steps"][-1]["score"], len(path["steps"])),
    )
    return best["steps"]


def analyze_string(
    source_string: str,
    max_depth: int = 5,
    top_k: int = 3,
    max_nodes: int = 100,
    include_ciphers: bool = True,
    flag_format: str | None = None,
) -> dict:
    """Analyze and multi-path solve a single ciphertext string."""
    if not source_string:
        raise ValueError("Input cannot be empty.")

    direct_flags = find_flags(source_string, flag_format=flag_format)
    if direct_flags:
        return {
            "source": source_string,
            "analysis": [],
            "layers": [{
                "depth": 0,
                "input": source_string,
                "encoding": None,
                "output": source_string,
                "score": 100.0,
                "flags": direct_flags,
            }],
            "paths": [{
                "steps": [],
                "final_value": source_string,
                "flags": direct_flags,
                "status": "flag_found",
            }],
            "flags": direct_flags,
        }

    analysis_results = analyze(
        source_string,
        include_ciphers=include_ciphers,
        flag_format=flag_format,
    )
    paths = solve_paths(
        source_string,
        max_depth=max_depth,
        top_k=top_k,
        max_nodes=max_nodes,
        include_ciphers=include_ciphers,
        flag_format=flag_format,
    )
    layer_results = _select_best_layers(paths)

    flags: list[str] = []
    for path in paths:
        for flag in path.get("flags", []):
            if flag not in flags:
                flags.append(flag)

    return {
        "source": source_string,
        "analysis": analysis_results,
        "layers": layer_results,
        "paths": paths,
        "flags": flags,
    }


def analyze_file(
    file_path: str,
    min_length: int = 4,
    max_depth: int = 5,
    top_k: int = 3,
    max_nodes: int = 100,
    include_ciphers: bool = True,
    flag_format: str | None = None,
) -> dict:
    path = Path(file_path)

    strings = extract_strings(
        str(path),
        min_length=min_length,
    )

    results = []
    discovered_flags = []
    cache: dict[str, dict] = {}

    for source_string in strings:
        if source_string in cache:
            item = dict(cache[source_string])
        else:
            item = analyze_string(
                source_string,
                max_depth=max_depth,
                top_k=top_k,
                max_nodes=max_nodes,
                include_ciphers=include_ciphers,
                flag_format=flag_format,
            )
            cache[source_string] = item

        for flag in item["flags"]:
            if flag not in discovered_flags:
                discovered_flags.append(flag)

        results.append(item)

    return {
        "file": str(path),
        "strings_found": len(strings),
        "flags_found": discovered_flags,
        "results": results,
    }
