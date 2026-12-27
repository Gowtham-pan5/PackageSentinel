# PackageSentinel — Linux Mint DurableTask sandbox demo

## Safety and scope
This is a defensive classroom prototype, not a production package manager.
It statically inspects wheel archives without importing candidate code and
blocks the three advisory-listed compromised versions before invoking pip.

- `BLOCK`: durabletask 1.4.1, 1.4.2, or 1.4.3; pip is not called.
- `REVIEW`: unknown version or suspicious static indicators; pip is not called.
- `NOT MALICIOUS (NO KNOWN INDICATORS)`: only the 1.4.0 baseline in this
  demo's explicit policy. This is not a guarantee that software is safe.

The advisory identifies 1.4.1–1.4.3 as compromised and says the malicious
behavior activates on import. Therefore this demo NEVER imports or executes
those releases. Its dynamic check is limited to installing the 1.4.0 baseline
in a temporary virtual environment and running `pip check`.

## Linux Mint setup

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
unzip PackageSentinel_MintLinux_Sandbox.zip
cd PackageSentinel_MintLinux_Sandbox
python3 sentinel.py install durabletask==1.4.1
```

Expected: `RISK LEVEL: BLOCK`, exit code 3, and an evidence JSON file under
`reports/`. pip is not invoked.

Try the clean baseline in dry-run mode:

```bash
python3 sentinel.py install durabletask==1.4.0
```

Optional dynamic baseline test (network required to retrieve the baseline):

```bash
python3 sentinel.py install durabletask==1.4.0 --execute-clean
```

This creates a temporary venv, installs only 1.4.0, runs `pip check`, records
the result, and deletes the venv. It does not import the package.

An unknown version should show `REVIEW` and will not be installed.

## Static wheel scan

If a wheel has already been provided to your lab as an evidence file:

```bash
python3 sentinel.py scan-wheel 1.4.1 ./evidence/durabletask-1.4.1-py3-none-any.whl
```

This hashes the wheel, scans Python source strings, and parses source with
`ast` without importing it. It writes a JSON report to `reports/`.

## Evidence output
Each command creates `reports/report-YYYYMMDD-HHMMSS.json`, containing the
package, version, risk level, reason, action, timestamp, SHA-256 (for wheel
scans), static findings, and dynamic-test status/output.

## Advisory
OSV / PyPA advisory: https://osv.dev/vulnerability/PYSEC-2026-207
It lists `durabletask` 1.4.1, 1.4.2, and 1.4.3 as compromised. The advisory
describes import-triggered behavior, so install-only observation is not enough
to establish safety.
