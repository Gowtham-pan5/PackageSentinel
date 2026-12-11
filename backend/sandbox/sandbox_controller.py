"""Create isolated VM sandboxes and run the install for N and N-1."""
from backend.config import SANDBOX_TIMEOUT_SECONDS
from backend.sandbox.runtime_monitor import collect_events
from backend.sandbox.event_normalizer import normalize


def run_install(ecosystem: str, release: dict) -> list[dict]:
    # TODO: restore clean VM snapshot, start eBPF monitor, run npm install / pip install,
    # stop after SANDBOX_TIMEOUT_SECONDS, return normalized events.
    raw = collect_events(ecosystem, release, SANDBOX_TIMEOUT_SECONDS)
    return normalize(raw)


def run_paired_install(ecosystem: str, candidate: dict, previous: dict | None):
    events_n = run_install(ecosystem, candidate)
    events_prev = run_install(ecosystem, previous) if previous else []
    return events_n, events_prev
