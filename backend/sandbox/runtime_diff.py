"""Find runtime behaviour present in N but not in N-1."""


def _key(e: dict) -> tuple:
    return (e["type"], e["detail"])


def diff_runtime(events_n: list[dict], events_prev: list[dict]) -> dict:
    prev_keys = {_key(e) for e in events_prev}
    new_events = [e for e in events_n if _key(e) not in prev_keys]
    by_type: dict[str, list] = {}
    for e in new_events:
        by_type.setdefault(e["type"], []).append(e)
    return {"new_events": new_events, "by_type": by_type}
