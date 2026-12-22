from __future__ import annotations

import json
from packagesentinel.analysis.archive import SourceFile


def parse_npm_package(files: list[SourceFile]) -> dict:
    for source in files:
        if source.path.endswith("package.json"):
            try:
                data = json.loads(source.text)
                return {
                    "name": data.get("name"),
                    "version": data.get("version"),
                    "dependencies": data.get("dependencies") or {},
                    "devDependencies": data.get("devDependencies") or {},
                    "optionalDependencies": data.get("optionalDependencies") or {},
                    "scripts": data.get("scripts") or {},
                    "engines": data.get("engines") or {},
                }
            except (ValueError, TypeError):
                return {"parse_error": "Invalid package.json"}
    return {"parse_error": "package.json not found"}
