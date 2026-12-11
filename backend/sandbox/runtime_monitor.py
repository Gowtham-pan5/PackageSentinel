"""eBPF-based monitor (process, file, env, network events) inside the sandbox."""


def collect_events(ecosystem: str, release: dict, timeout: int) -> list[dict]:
    # TODO: attach bcc/bpftrace probes (execsnoop, opensnoop, tcpconnect) and collect logs
    return []
