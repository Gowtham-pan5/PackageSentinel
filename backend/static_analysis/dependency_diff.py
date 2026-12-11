"""Diff dependency declarations between two releases."""


def diff_dependencies(old: dict, new: dict) -> dict:
    added = {k: v for k, v in new.items() if k not in old}
    removed = {k: v for k, v in old.items() if k not in new}
    changed = {k: (old[k], new[k]) for k in new if k in old and old[k] != new[k]}
    return {"added": added, "removed": removed, "changed": changed}
