from collections import deque

from app.analyzer.analyzer import analyze
from app.flagfinder.flag_finder import find_flags


def solve_paths(
    value: str,
    max_depth: int = 5,
    top_k: int = 3,
    max_nodes: int = 100,
    include_ciphers: bool = True,
    flag_format: str | None = None,
    stop_on_flag: bool = True,
) -> list[dict]:
    if not value:
        raise ValueError("Input cannot be empty.")

    if max_depth < 0:
        raise ValueError("Maximum depth cannot be negative.")

    if top_k < 1:
        raise ValueError("top_k must be at least 1.")

    if max_nodes < 1:
        raise ValueError("Maximum nodes must be at least 1.")

    queue = deque([(value, [], {value})])
    global_seen = {value}
    completed_paths = []
    nodes_explored = 0

    while queue and nodes_explored < max_nodes:
        current, history, visited = queue.popleft()
        nodes_explored += 1

        flags = find_flags(current, flag_format=flag_format)

        if flags:
            completed_paths.append({
                "steps": history,
                "final_value": current,
                "flags": flags,
                "status": "flag_found",
            })
            if stop_on_flag:
                return completed_paths
            continue

        if len(history) >= max_depth:
            completed_paths.append({
                "steps": history,
                "final_value": current,
                "flags": [],
                "status": "max_depth",
            })
            continue

        if include_ciphers and flag_format is None:
            candidates = analyze(current)
        else:
            candidates = analyze(
                current,
                include_ciphers=include_ciphers,
                flag_format=flag_format,
            )

        if not candidates:
            completed_paths.append({
                "steps": history,
                "final_value": current,
                "flags": [],
                "status": "no_candidates",
            })
            continue

        expanded = False

        for candidate in candidates[:top_k]:
            output = candidate["output"]

            if output == current or output in visited or output in global_seen:
                continue

            step_flags = find_flags(output, flag_format=flag_format)
            step = {
                "depth": len(history),
                "input": current,
                "encoding": candidate["encoding"],
                "output": output,
                "score": candidate["score"],
                "flags": step_flags,
            }

            next_history = history + [step]
            next_visited = visited | {output}
            global_seen.add(output)

            if step_flags:
                completed_paths.append({
                    "steps": next_history,
                    "final_value": output,
                    "flags": step_flags,
                    "status": "flag_found",
                })
                if stop_on_flag:
                    return completed_paths
            else:
                queue.append((
                    output,
                    next_history,
                    next_visited,
                ))

            expanded = True

        if not expanded:
            completed_paths.append({
                "steps": history,
                "final_value": current,
                "flags": [],
                "status": "dead_end",
            })

    # Preserve unfinished paths if the search budget is exhausted.
    while queue:
        current, history, _ = queue.popleft()
        completed_paths.append({
            "steps": history,
            "final_value": current,
            "flags": [],
            "status": "node_limit",
        })

    return completed_paths
