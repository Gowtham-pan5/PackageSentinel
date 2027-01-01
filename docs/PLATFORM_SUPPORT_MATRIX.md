# Platform support matrix
| Capability | Linux | Windows |
|---|---|---|
| Static/advisory/dependency analysis | yes | yes (client/API) |
| Local backend + dashboard API | yes | yes |
| Docker sandbox | if Docker present | no (Linux worker) |
| eBPF telemetry | if bpftool/libbpf/bpftrace + BTF | unavailable |
| Firecracker | if /dev/kvm + binary | unavailable |
| Bubblewrap offline install | if bwrap present | unavailable |
Missing capability => incomplete evidence, never fake success.
