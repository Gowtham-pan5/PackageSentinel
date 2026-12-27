from __future__ import annotations

import argparse
import os
import subprocess
import sys


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ecosystem", choices=("pypi", "npm"), required=True)
    parser.add_argument("--artifact", required=True)
    args = parser.parse_args()
    os.makedirs("/work", exist_ok=True)

    if args.ecosystem == "pypi":
        command = [
            sys.executable, "-m", "pip", "install", "--disable-pip-version-check",
            "--no-input", "--no-cache-dir", "--no-deps", "--no-build-isolation",
            "--target", "/work/python-installed", args.artifact,
        ]
    else:
        command = [
            "npm", "install", "--prefix", "/work/npm-installed", "--no-audit",
            "--no-fund", "--offline", "--ignore-scripts=false", args.artifact,
        ]

    # The container is network-isolated and disposable. Do not add package imports here.
    completed = subprocess.run(command, check=False, timeout=240)
    print(f"PACKAGESENTINEL_INSTALL_EXIT={completed.returncode}", flush=True)
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
