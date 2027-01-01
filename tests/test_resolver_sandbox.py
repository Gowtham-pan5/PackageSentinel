"""Unit tests for the completed resolver, wheelhouse, and sandbox runner.

No network: registry traffic is served by httpx.MockTransport and
subprocess calls are injected fakes.
"""
import asyncio
import base64
import hashlib
import json
import subprocess
from pathlib import Path

import httpx
import pytest

from packagesentinel.analyzer.dependency_resolver import (
    ResolutionStatus,
    TransitiveDependencyResolver,
    parse_npm_spec,
)
from packagesentinel.analyzer.npm_semver import satisfies
from packagesentinel.sandbox.offline_runner import (
    OfflineSandboxRunner,
    SandboxExecutionResult,
    ScanVerdict,
    finalize_verdict,
)
from packagesentinel.sandbox.wheelhouse import (
    build_npm_wheelhouse,
    build_pypi_wheelhouse,
    verify_integrity,
)


# -- npm semver ranges ------------------------------------------------------

@pytest.mark.parametrize("version,range_spec,expected", [
    ("4.18.3", "4.18.3", True),
    ("4.18.4", "^4.18.3", True),
    ("5.0.0", "^4.18.3", False),
    ("0.2.9", "^0.2.3", True),
    ("0.3.0", "^0.2.3", False),
    ("0.0.4", "^0.0.3", False),
    ("1.2.9", "~1.2.3", True),
    ("1.3.0", "~1.2.3", False),
    ("1.9.0", "~1", True),
    ("1.5.0", "1.x", True),
    ("1.2.5", "1.2.x", True),
    ("9.9.9", "*", True),
    ("1.2.3", ">=1.2.3 <2.0.0", True),
    ("2.0.0", ">=1.2.3 <2.0.0", False),
    ("3.0.0", "^1.0.0 || ^3.0.0", True),
    ("2.0.0", "^1.0.0 || ^3.0.0", False),
    ("1.5.0", "1.2.3 - 2.3.4", True),
    ("2.3.9", "1.2 - 2.3", True),
    ("2.4.0", "1.2 - 2.3", False),
    ("1.3.0", ">1.2", True),
    ("1.2.9", ">1.2", False),
    ("1.2.9", "<=1.2", True),
    ("2.0.0-beta.1", "^1.0.0", False),   # prerelease rule
    ("1.0.0-beta.2", "^1.0.0-beta.1", True),
    ("7.0.0", "^7.0.0", True),
    ("6.0.0", "^7.0.0", False),
])
def test_npm_semver_ranges(version, range_spec, expected):
    assert satisfies(version, range_spec) is expected


def test_parse_npm_spec():
    assert parse_npm_spec("express@4.18.3") == ("express", "4.18.3")
    assert parse_npm_spec("is-number@^7.0.0") == ("is-number", "^7.0.0")
    assert parse_npm_spec("express") == ("express", "latest")
    assert parse_npm_spec("@scope/pkg@~1.2.0") == ("@scope/pkg", "~1.2.0")
    assert parse_npm_spec("@scope/pkg") == ("@scope/pkg", "latest")


# -- resolver with mocked registries ----------------------------------------

def _pypi_doc(name, version, requires_dist, releases=None):
    return {
        "info": {"name": name, "version": version, "requires_dist": requires_dist},
        "releases": releases or {version: [{"filename": f"{name}-{version}.whl"}]},
    }


def _mock_resolver(pypi_docs=None, npm_docs=None, counter=None):
    pypi_docs = pypi_docs or {}
    npm_docs = npm_docs or {}

    def handler(request: httpx.Request) -> httpx.Response:
        if counter is not None:
            counter.append(str(request.url))
        url = str(request.url)
        if url.startswith("https://pypi.org/pypi/"):
            key = url[len("https://pypi.org/pypi/"):].removesuffix("/json")
            doc = pypi_docs.get(key)
            return httpx.Response(200, json=doc) if doc else httpx.Response(404, json={})
        if url.startswith("https://registry.npmjs.org/"):
            from urllib.parse import unquote
            name = unquote(url[len("https://registry.npmjs.org/"):])
            doc = npm_docs.get(name)
            return httpx.Response(200, json=doc) if doc else httpx.Response(404, json={})
        return httpx.Response(404, json={})

    return TransitiveDependencyResolver(transport=httpx.MockTransport(handler))


def test_pypi_conflict_detection_records_both_versions():
    docs = {
        "rootpkg": _pypi_doc("rootpkg", "1.0", ["a>=1", "b>=1"]),
        "a": _pypi_doc("a", "1.0", ["shared<2"]),
        "b": _pypi_doc("b", "1.0", ["shared>=2"]),
        "shared": {
            "info": {"name": "shared", "version": "2.0", "requires_dist": []},
            "releases": {"1.0": [{"filename": "shared-1.0.whl"}],
                         "2.0": [{"filename": "shared-2.0.whl"}]},
        },
        "shared/1.0": _pypi_doc("shared", "1.0", []),
    }
    result = asyncio.run(_mock_resolver(pypi_docs=docs).resolve("rootpkg==1.0"))
    assert result.status is ResolutionStatus.INCOMPLETE
    assert result.conflicts
    assert "shared==1.0" in result.nodes
    assert "shared==2.0" in result.nodes


def test_pypi_marker_and_extras():
    docs = {
        "rootpkg": _pypi_doc("rootpkg", "1.0", [
            "base-dep>=1",
            "win-dep>=1; sys_platform == 'win32'",
            "extra-dep>=1; extra == 'feature'",
            "oldpy-dep>=1; python_version < '3.0'",
        ]),
        "base-dep": _pypi_doc("base-dep", "1.0", []),
        "win-dep": _pypi_doc("win-dep", "1.0", []),
        "extra-dep": _pypi_doc("extra-dep", "1.0", []),
        "oldpy-dep": _pypi_doc("oldpy-dep", "1.0", []),
    }
    resolver = _mock_resolver(pypi_docs=docs)
    plain = asyncio.run(resolver.resolve("rootpkg==1.0"))
    assert plain.status is ResolutionStatus.COMPLETE
    assert set(plain.nodes) == {"rootpkg==1.0", "base-dep==1.0"}

    with_extra = asyncio.run(resolver.resolve("rootpkg[feature]==1.0"))
    assert "extra-dep==1.0" in with_extra.nodes
    assert "win-dep==1.0" not in with_extra.nodes


def test_pypi_metadata_caching_no_double_fetch():
    counter = []
    docs = {
        "rootpkg": _pypi_doc("rootpkg", "1.0", ["dep>=1", "other>=1"]),
        "dep": _pypi_doc("dep", "1.0", ["leaf>=1"]),
        "other": _pypi_doc("other", "1.0", ["leaf>=1"]),
        "leaf": _pypi_doc("leaf", "1.0", []),
    }
    resolver = _mock_resolver(pypi_docs=docs, counter=counter)
    result = asyncio.run(resolver.resolve("rootpkg==1.0"))
    assert result.status is ResolutionStatus.COMPLETE
    leaf_fetches = [u for u in counter if "/leaf/" in u]
    assert len(leaf_fetches) == 1


def test_pypi_unavailable_pin_never_substituted():
    docs = {
        "durabletask": {
            "info": {"name": "durabletask", "version": "1.14.0", "requires_dist": []},
            "releases": {"1.4.0": [{"filename": "durabletask-1.4.0.whl"}],
                         "1.14.0": [{"filename": "durabletask-1.14.0.whl"}]},
        },
    }
    result = asyncio.run(_mock_resolver(pypi_docs=docs).resolve("durabletask==1.4.1"))
    assert result.status is ResolutionStatus.INCOMPLETE
    assert result.nodes == {}


def test_npm_graph_peer_and_optional():
    npm_docs = {
        "express": {
            "dist-tags": {"latest": "4.18.3"},
            "versions": {
                "4.18.3": {
                    "dependencies": {"debug": "2.6.9"},
                    "optionalDependencies": {"fsevents": "^2.0.0"},
                    "peerDependencies": {"react": "^18.0.0"},
                    "dist": {"tarball": "https://example.invalid/express.tgz",
                             "integrity": "sha512-abc"},
                },
                "4.18.2": {"dependencies": {}},
            },
        },
        "debug": {
            "dist-tags": {"latest": "2.6.9"},
            "versions": {"2.6.9": {"dependencies": {"ms": "2.0.0"}}},
        },
        "ms": {"dist-tags": {"latest": "2.0.0"}, "versions": {"2.0.0": {}}},
        # fsevents deliberately absent -> optional warning, not an error.
    }
    result = asyncio.run(
        _mock_resolver(npm_docs=npm_docs).resolve("express@4.18.3", ecosystem="npm")
    )
    assert result.status is ResolutionStatus.COMPLETE
    assert set(result.nodes) == {"express@4.18.3", "debug@2.6.9", "ms@2.0.0"}
    assert result.peer_dependencies == {"express@4.18.3": ["react@^18.0.0"]}
    assert any("fsevents" in w for w in result.warnings)
    assert result.nodes["ms@2.0.0"].depth == 2


def test_npm_spec_does_not_touch_pypi():
    counter = []
    npm_docs = {
        "is-number": {
            "dist-tags": {"latest": "7.0.0"},
            "versions": {"6.0.0": {}, "7.0.0": {}},
        },
    }
    resolver = _mock_resolver(npm_docs=npm_docs, counter=counter)
    result = asyncio.run(resolver.resolve("is-number@^6.0.0", ecosystem="npm"))
    assert set(result.nodes) == {"is-number@6.0.0"}
    assert all("pypi.org" not in url for url in counter)


# -- wheelhouse (mocked subprocess) ------------------------------------------

def _fake_pip_runner(fail_for=()):
    def runner(cmd, capture_output, text, timeout, check):
        spec = cmd[-1]
        dest = Path(cmd[cmd.index("-d") + 1])
        name, _, version = spec.partition("==")
        if name in fail_for:
            return subprocess.CompletedProcess(cmd, 1, "", f"ERROR: No matching distribution found for {spec}")
        filename = f"{name.replace('-', '_')}-{version or '1.0'}-py3-none-any.whl"
        (dest / filename).write_bytes(b"fake wheel bytes")
        return subprocess.CompletedProcess(cmd, 0, "downloaded", "")
    return runner


class _Node:
    def __init__(self, name, version, metadata=None, ecosystem="pypi"):
        self.name, self.version = name, version
        self.metadata = metadata or {}
        self.ecosystem = ecosystem


def test_wheelhouse_pypi_download_and_missing(tmp_path):
    nodes = [_Node("durabletask", "1.4.0"), _Node("grpcio", "1.86.1")]
    result = build_pypi_wheelhouse(
        nodes, tmp_path, runner=_fake_pip_runner(fail_for={"grpcio"})
    )
    assert result.status == "incomplete"
    by_name = {e.name: e for e in result.entries}
    assert by_name["durabletask"].status == "downloaded"
    assert by_name["durabletask"].sha256
    assert by_name["grpcio"].status == "missing"
    assert [e.name for e in result.missing] == ["grpcio"]


def test_wheelhouse_pypi_hash_mismatch(tmp_path):
    nodes = [_Node("durabletask", "1.4.0", metadata={"sha256": "0" * 64})]
    result = build_pypi_wheelhouse(nodes, tmp_path, runner=_fake_pip_runner())
    assert result.entries[0].status == "hash_mismatch"
    assert result.status == "incomplete"


def test_wheelhouse_npm_pack_and_integrity(tmp_path):
    payload = b"fake tarball"
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(payload).digest()).decode()

    def runner(cmd, capture_output, text, timeout, check):
        assert "--ignore-scripts" in cmd
        dest = Path(cmd[cmd.index("--pack-destination") + 1])
        (dest / "is-number-7.0.0.tgz").write_bytes(payload)
        return subprocess.CompletedProcess(cmd, 0, "is-number-7.0.0.tgz", "")

    nodes = [_Node("is-number", "7.0.0", metadata={"integrity": integrity}, ecosystem="npm")]
    result = build_npm_wheelhouse(nodes, tmp_path, runner=runner)
    assert result.status == "complete"
    assert result.entries[0].filename == "is-number-7.0.0.tgz"
    assert verify_integrity(tmp_path / "npm" / "is-number-7.0.0.tgz", integrity)


# -- sandbox runner ------------------------------------------------------------

def test_runner_bwrap_command_isolation(tmp_path):
    runner = OfflineSandboxRunner(tmp_path)
    artifact = tmp_path / "durabletask-1.4.0-py3-none-any.whl"
    artifact.write_bytes(b"x")
    inner = runner._install_command(
        "pypi", artifact.name, in_bwrap=True,
        venv_python=Path("/tmp/venv/bin/python"), job_dir=tmp_path,
    )
    cmd = runner._bwrap_command(
        inner, job_dir=tmp_path, artifact_path=artifact,
        venv_python=Path("/tmp/venv/bin/python"), ecosystem="pypi",
    )
    joined = " ".join(cmd)
    assert "--unshare-net" in cmd
    assert "--clearenv" in cmd
    assert "--cap-drop" in cmd
    assert "/input/durabletask-1.4.0-py3-none-any.whl" in joined
    assert "--target" in inner and "/work/target" in inner
    assert "--no-index" in inner


def test_runner_npm_command_foreground_scripts(tmp_path):
    runner = OfflineSandboxRunner(tmp_path)
    inner = runner._install_command(
        "npm", "is-number-7.0.0.tgz", in_bwrap=True,
        venv_python=Path("/tmp/venv/bin/python"), job_dir=tmp_path,
        npm_tarballs=["debug-2.6.9.tgz"],
    )
    assert "--offline" in inner
    assert "--foreground-scripts" in inner
    assert "/wheelhouse/npm/debug-2.6.9.tgz" in inner


def test_runner_result_fields_and_finalize():
    result = SandboxExecutionResult(
        "pkg", "j", "/cg", True, ScanVerdict.INCOMPLETE,
        isolation_level="bubblewrap", install_target="/tmp/x/target",
        target_cleaned=True, ecosystem="pypi",
    )
    assert result.isolation_level == "bubblewrap"
    assert result.target_cleaned is True
    assert finalize_verdict(result, "complete", None) is ScanVerdict.INCOMPLETE
    assert finalize_verdict(result, "complete", 0.05) is ScanVerdict.CLEAN
    assert finalize_verdict(result, "incomplete", 0.05) is ScanVerdict.INCOMPLETE


def test_runner_missing_artifact_is_incomplete_not_executed(tmp_path):
    runner = OfflineSandboxRunner(tmp_path)
    result = runner.run_isolated_install(
        tmp_path / "nope-1.0-py3-none-any.whl", "t1", "job-t1",
        Path("/tmp/venv/bin/python"),
    )
    assert result.install_succeeded is False
    assert result.verdict is ScanVerdict.INCOMPLETE
    assert result.target_cleaned is True


def test_semver_spaced_comparators():
    from packagesentinel.analyzer.npm_semver import max_satisfying, satisfies
    assert satisfies("2.1.2", ">= 2.1.2 < 3")
    assert not satisfies("3.0.0", ">= 2.1.2 < 3")
    assert max_satisfying(["2.1.2", "2.1.3", "3.0.0"], ">= 2.1.2 < 3") == "2.1.3"
