import argparse
import json
import sys

from app.core.file_analyzer import analyze_file


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="cryptohunter",
        description="Analyze CTF challenge files for encoded strings and flags.",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    file_parser = subparsers.add_parser(
        "analyze-file",
        help="Extract and analyze strings from a file.",
    )

    file_parser.add_argument("file_path")
    file_parser.add_argument(
        "--min-length",
        type=int,
        default=4,
        help="Minimum printable string length (default: 4).",
    )
    file_parser.add_argument(
        "--max-depth",
        type=int,
        default=5,
        help="Maximum decoding depth (default: 5).",
    )
    file_parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON.",
    )

    args = parser.parse_args()

    if args.command == "analyze-file":
        try:
            result = analyze_file(
                args.file_path,
                min_length=args.min_length,
                max_depth=args.max_depth,
            )
        except (OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0

        print(f"File: {result['file']}")
        print(f"Strings found: {result['strings_found']}")
        print()

        for item in result["results"]:
            print(f"Source: {item['source']}")

            for candidate in item["analysis"]:
                print(
                    f"  [{candidate['encoding']}] "
                    f"{candidate['output']!r} "
                    f"(score: {candidate['score']})"
                )

            for step in item["layers"]:
                if step["encoding"] is not None:
                    print(
                        f"  Layer {step['depth'] + 1}: "
                        f"{step['encoding']} -> {step['output']!r}"
                    )

            if item["flags"]:
                print(f"  Flags: {', '.join(item['flags'])}")

            print()

        print("Discovered flags:")

        if result["flags_found"]:
            for flag in result["flags_found"]:
                print(f"  {flag}")
        else:
            print("  None found")

        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
