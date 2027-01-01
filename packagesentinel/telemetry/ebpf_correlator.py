"""Correlate eBPF events to sandbox jobs.

Events arrive from the BPF probe (``ebpf/sentinel_probe.bpf.c`` via
``telemetry/loader.py``) or from the bpftrace fallback. Attribution is by
cgroup id first: an event whose cgroup is not a registered job is host
noise and is dropped. Lineage is keyed by ``(job_id, pid, start_time_ns)``
so a reused PID never inherits another process's ancestry.
"""
from __future__ import annotations

import os
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Union

# Probe wire codes (enum ps_event_type in sentinel_probe.bpf.c).
EVENT_TYPE_NAMES: Dict[int, str] = {
    1: "execve",
    2: "connect",
    3: "openat_sensitive",
    4: "unlinkat",
}
EVENT_TYPE_CODES: Dict[str, int] = {name: code for code, name in EVENT_TYPE_NAMES.items()}

DEFAULT_MAX_EVENTS_PER_JOB = 10_000

_ProcessKey = Tuple[str, int, int]  # (job_id, pid, start_time_ns)


@dataclass
class CorrelatedEvent:
    job_id: str
    package_name: str
    timestamp_ns: int
    cgroup_id: int
    pid: int
    ppid: int
    event_type: str
    comm: str
    target: str
    ancestry: List[str] = field(default_factory=list)
    start_time_ns: int = 0
    parent_start_time_ns: int = 0
    family: int = 0
    port: int = 0
    addr: str = ""
    flags: int = 0
    stored: bool = True  # False when dropped by the per-job bound


def normalize_event_type(event_type: Union[int, str]) -> str:
    if isinstance(event_type, int):
        return EVENT_TYPE_NAMES.get(event_type, f"unknown_{event_type}")
    lowered = str(event_type).strip().lower()
    if lowered.isdigit():
        return EVENT_TYPE_NAMES.get(int(lowered), f"unknown_{lowered}")
    return lowered


class JobEventCorrelator:
    """Maps cgroup_id + PID lineage to active sandbox jobs (thread-safe)."""

    def __init__(self, max_events_per_job: int = DEFAULT_MAX_EVENTS_PER_JOB) -> None:
        if max_events_per_job <= 0:
            raise ValueError("max_events_per_job must be positive")
        self.max_events_per_job = max_events_per_job
        self._lock = threading.RLock()
        self._cgroup_to_job: Dict[int, Tuple[str, str]] = {}
        self._job_to_cgroup: Dict[str, int] = {}
        self._pid_comm: Dict[_ProcessKey, str] = {}
        self._pid_parent: Dict[_ProcessKey, Tuple[int, int]] = {}  # -> (ppid, parent_start)
        self._latest_key_for_pid: Dict[Tuple[str, int], _ProcessKey] = {}
        self._job_events: Dict[str, List[CorrelatedEvent]] = {}
        self._dropped_counts: Dict[str, int] = {}

    @staticmethod
    def get_cgroup_id(cgroup_path: str) -> int:
        """cgroup v2 id as the kernel reports it: inode of the cgroup dir."""
        return os.stat(cgroup_path).st_ino

    def register_job(self, job_id: str, package_name: str, cgroup_path: str) -> int:
        cgid = self.get_cgroup_id(cgroup_path)
        return self.register_job_cgroup_id(job_id, package_name, cgid)

    def register_job_cgroup_id(self, job_id: str, package_name: str, cgroup_id: int) -> int:
        with self._lock:
            previous = self._job_to_cgroup.get(job_id)
            if previous is not None and previous != cgroup_id:
                self._cgroup_to_job.pop(previous, None)
            self._cgroup_to_job[cgroup_id] = (job_id, package_name)
            self._job_to_cgroup[job_id] = cgroup_id
            self._job_events.setdefault(job_id, [])
            self._dropped_counts.setdefault(job_id, 0)
            return cgroup_id

    def unregister_job(self, cgroup_id: int, *, drop_events: bool = False) -> None:
        """Stop attributing events to this cgroup and clean lineage maps.

        Stored events are kept by default so the caller can still read the
        finished job's evidence; pass ``drop_events=True`` to discard them.
        """
        with self._lock:
            job_info = self._cgroup_to_job.pop(cgroup_id, None)
            if job_info is None:
                return
            job_id, _ = job_info
            if self._job_to_cgroup.get(job_id) == cgroup_id:
                self._job_to_cgroup.pop(job_id, None)
            self._pid_comm = {k: v for k, v in self._pid_comm.items() if k[0] != job_id}
            self._pid_parent = {k: v for k, v in self._pid_parent.items() if k[0] != job_id}
            self._latest_key_for_pid = {
                k: v for k, v in self._latest_key_for_pid.items() if k[0] != job_id
            }
            if drop_events:
                self._job_events.pop(job_id, None)
                self._dropped_counts.pop(job_id, None)

    def _parent_key(self, job_id: str, ppid: int, parent_start_time_ns: int) -> Optional[_ProcessKey]:
        if ppid <= 1:
            return None
        if parent_start_time_ns:
            exact = (job_id, ppid, parent_start_time_ns)
            return exact if exact in self._pid_comm else None
        # Legacy events without start times: fall back to the most recent
        # process seen with this pid in the job.
        return self._latest_key_for_pid.get((job_id, ppid))

    def ingest_raw_event(
        self,
        timestamp_ns: int,
        cgroup_id: int,
        pid: int,
        ppid: int,
        event_type: Union[int, str],
        comm: str,
        target: str,
        start_time_ns: int = 0,
        parent_start_time_ns: int = 0,
        family: int = 0,
        port: int = 0,
        addr: str = "",
        flags: int = 0,
    ) -> Optional[CorrelatedEvent]:
        with self._lock:
            job_info = self._cgroup_to_job.get(cgroup_id)
            if not job_info:
                return None  # host noise: not a tracked job cgroup
            job_id, package_name = job_info

            key: _ProcessKey = (job_id, pid, start_time_ns)
            ancestry: List[str] = []
            seen = {key}
            parent_key = self._parent_key(job_id, ppid, parent_start_time_ns)
            while parent_key is not None and parent_key not in seen:
                seen.add(parent_key)
                ancestry.append(f"{self._pid_comm[parent_key]}({parent_key[1]})")
                next_ppid, next_start = self._pid_parent.get(parent_key, (0, 0))
                parent_key = self._parent_key(job_id, next_ppid, next_start)

            self._pid_comm[key] = comm
            self._pid_parent[key] = (ppid, parent_start_time_ns)
            self._latest_key_for_pid[(job_id, pid)] = key

            event = CorrelatedEvent(
                job_id=job_id,
                package_name=package_name,
                timestamp_ns=timestamp_ns,
                cgroup_id=cgroup_id,
                pid=pid,
                ppid=ppid,
                event_type=normalize_event_type(event_type),
                comm=comm,
                target=target,
                ancestry=list(reversed(ancestry)),
                start_time_ns=start_time_ns,
                parent_start_time_ns=parent_start_time_ns,
                family=family,
                port=port,
                addr=addr,
                flags=flags,
            )
            events = self._job_events.setdefault(job_id, [])
            if len(events) >= self.max_events_per_job:
                event.stored = False
                self._dropped_counts[job_id] = self._dropped_counts.get(job_id, 0) + 1
            else:
                events.append(event)
            return event

    def get_events_for_job(self, job_id: str) -> List[CorrelatedEvent]:
        with self._lock:
            return list(self._job_events.get(job_id, []))

    def get_dropped_count(self, job_id: str) -> int:
        """Events dropped by the per-job bound (ringbuf drops are counted
        separately in the probe's dropped_events map)."""
        with self._lock:
            return self._dropped_counts.get(job_id, 0)

    def active_jobs(self) -> List[str]:
        with self._lock:
            return sorted(self._job_to_cgroup)
