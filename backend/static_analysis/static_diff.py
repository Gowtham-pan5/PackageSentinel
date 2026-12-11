"""Static comparison of release N against N-1 (5 evidence categories)."""
from backend.static_analysis import npm_parser, pypi_parser
from backend.static_analysis.dependency_diff import diff_dependencies
from backend.static_analysis.code_indicators import find_indicators

PARSERS = {"npm": npm_parser, "pypi": pypi_parser}


def run_static_diff(ecosystem: str, candidate: dict, previous: dict | None) -> dict:
    parser = PARSERS[ecosystem]
    new = parser.parse_release(candidate)
    old = parser.parse_release(previous) if previous else {"hooks": {}, "dependencies": {}, "files": {}}
    return {
        "hooks_changed": {k: v for k, v in new["hooks"].items() if old["hooks"].get(k) != v},
        "dependencies": diff_dependencies(old["dependencies"], new["dependencies"]),
        "indicators": find_indicators(new["files"], old["files"]),
    }
