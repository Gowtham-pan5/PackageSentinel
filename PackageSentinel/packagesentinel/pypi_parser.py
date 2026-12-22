from __future__ import annotations

import configparser
import re
import tomllib
from packagesentinel.analysis.archive import SourceFile


def parse_pypi_package(files: list[SourceFile]) -> dict:
    result = {"name": None, "version": None, "dependencies": [], "build_backend": None, "parse_warnings": []}
    for source in files:
        name = source.path.rsplit("/", 1)[-1]
        try:
            if name == "pyproject.toml":
                data = tomllib.loads(source.text)
                project = data.get("project") or {}
                result["name"] = project.get("name") or result["name"]
                result["version"] = project.get("version") or result["version"]
                result["dependencies"].extend(project.get("dependencies") or [])
                build = data.get("build-system") or {}
                result["build_backend"] = build.get("build-backend")
            elif name == "PKG-INFO" or name == "METADATA":
                for line in source.text.splitlines():
                    if line.startswith("Name:"):
                        result["name"] = line.partition(":")[2].strip()
                    elif line.startswith("Version:"):
                        result["version"] = line.partition(":")[2].strip()
                    elif line.startswith("Requires-Dist:"):
                        result["dependencies"].append(line.partition(":")[2].strip())
        except (ValueError, tomllib.TOMLDecodeError):
            result["parse_warnings"].append(f"Could not parse {source.path}")
    result["dependencies"] = sorted(set(result["dependencies"]))
    return result
