from __future__ import annotations

import functools
import http.server
import os
import subprocess
import sys
import threading
import zipfile
from pathlib import Path

from packagesentinel.gate import EXIT_BLOCK, run_gate


def _build_local_index(root: Path, pkg: str = "benign_live_pkg", version: str = "0.1.0") -> tuple[str, Path]:
    index_dir = root / "index"
    simple_dir = index_dir / "simple" / pkg.replace("_", "-")
    simple_dir.mkdir(parents=True)
    whl_name = f"{pkg}-{version}-py3-none-any.whl"
    whl_path = simple_dir / whl_name
    dist_info = f"{pkg}-{version}.dist-info"
    with zipfile.ZipFile(whl_path, "w") as zf:
        zf.writestr(f"{pkg}/__init__.py", "LIVE_OK = True\n")
        zf.writestr(f"{dist_info}/METADATA", f"Metadata-Version: 2.1\nName: {pkg}\nVersion: {version}\n")
        zf.writestr(f"{dist_info}/WHEEL", "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        zf.writestr(f"{dist_info}/RECORD", "")
    (simple_dir / "index.html").write_text(
        f'<html><body><a href="{whl_name}">{whl_name}</a></body></html>\n',
        encoding="utf-8",
    )
    (index_dir / "simple" / "index.html").write_text(
        f'<html><body><a href="{pkg.replace("_", "-")}/">{pkg}</a></body></html>\n',
        encoding="utf-8",
    )
    return whl_name, index_dir


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


def test_real_allow_and_block_via_default_executor_local_index(tmp_path: Path):
    _, index_dir = _build_local_index(tmp_path)
    handler = functools.partial(_QuietHandler, directory=str(index_dir))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # Install real shims into a temp dir so PATH resolution excludes them.
        shim_dir = tmp_path / "shims"
        repo_root = Path(__file__).resolve().parents[1]
        env_install = {**os.environ, "PACKAGESENTINEL_SHIM_DIR": str(shim_dir)}
        subprocess.run(
            ["/bin/bash", str(repo_root / "linux" / "install_protection.sh")],
            env=env_install, check=True, capture_output=True, text=True,
        )
        shim_env = {
            **os.environ,
            "PACKAGESENTINEL_SHIM_DIR": str(shim_dir),
            "PACKAGESENTINEL_PYTHON": sys.executable,
            "PATH": f"{shim_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            "PIP_INDEX_URL": f"http://127.0.0.1:{port}/simple",
            "PIP_TRUSTED_HOST": "127.0.0.1",
            "PIP_NO_CACHE_DIR": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        }

        # 1. Passthrough via actual shim binary
        ver = subprocess.run([str(shim_dir / "pip"), "--version"], env=shim_env,
                             capture_output=True, text=True, check=False)
        assert ver.returncode == 0 and ver.stdout.startswith("pip "), ver.stderr

        # 2. Real BLOCK prevents installation using the real default executor
        blocked_target = tmp_path / "blocked_target"
        rc_block = run_gate(
            "pip",
            ["install", "--target", str(blocked_target), "benign_live_pkg==0.1.0"],
            analyzer=lambda e, n, v: {"decision": "BLOCK", "verdict_basis": "test", "risk_score": 100},
            env=shim_env,
        )
        assert rc_block == EXIT_BLOCK
        assert not (blocked_target / "benign_live_pkg").exists()

        # 3. Real ALLOW executes real pip (excluding shim dir) and installs the package
        allowed_target = tmp_path / "allowed_target"
        rc_allow = run_gate(
            "pip",
            ["install", "--target", str(allowed_target), "benign_live_pkg==0.1.0"],
            analyzer=lambda e, n, v: {"decision": "ALLOW", "verdict_basis": "test", "risk_score": 0},
            env=shim_env,
        )
        assert rc_allow == 0
        init_py = allowed_target / "benign_live_pkg" / "__init__.py"
        assert init_py.is_file()
        assert "LIVE_OK = True" in init_py.read_text(encoding="utf-8")

        # 4. Clean uninstall via real uninstall script
        subprocess.run(
            ["/bin/bash", str(repo_root / "linux" / "uninstall_protection.sh")],
            env=env_install, check=True, capture_output=True, text=True,
        )
        assert not shim_dir.exists()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
