from pathlib import Path

from app.analyzer.analyzer import analyze
from app.core.multi_layer_solver import solve_layers
from app.extractors.string_extractor import extract_strings
from app.flagfinder.flag_finder import find_flags


def analyze_file(
    file_path: str,
    min_length: int = 4,
    max_depth: int = 5,
) -> dict:
    path = Path(file_path)

    strings = extract_strings(
        str(path),
        min_length=min_length,
    )

    results = []
    discovered_flags = []

    for source_string in strings:
        direct_flags = find_flags(source_string)
        analysis_results = analyze(source_string)
        layer_results = solve_layers(
            source_string,
            max_depth=max_depth,
        )

        flags = list(direct_flags)

        for step in layer_results:
            for flag in step.get("flags", []):
                if flag not in flags:
                    flags.append(flag)

        for flag in flags:
            if flag not in discovered_flags:
                discovered_flags.append(flag)

        results.append({
            "source": source_string,
            "analysis": analysis_results,
            "layers": layer_results,
            "flags": flags,
        })

    return {
        "file": str(path),
        "strings_found": len(strings),
        "flags_found": discovered_flags,
        "results": results,
    }
