"""Parse a PyPI release: setup.py / pyproject.toml build hooks, deps, source files."""


def parse_release(release: dict) -> dict:
    # TODO: download + unpack sdist/wheel, inspect setup.py (AST) and pyproject.toml
    return {"hooks": {}, "dependencies": {}, "files": {}}
