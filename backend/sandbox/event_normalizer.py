"""Convert raw tool output into a common event schema."""
# {"type": "process|file|env|network", "detail": str, "timestamp": float}


def normalize(raw_events: list[dict]) -> list[dict]:
    return [
        {"type": e.get("type", "unknown"), "detail": e.get("detail", ""), "timestamp": e.get("timestamp", 0.0)}
        for e in raw_events
    ]
