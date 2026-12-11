from unittest.mock import patch
from backend.registry.version_pairer import pair_versions


@patch("backend.registry.version_pairer.list_versions", return_value=["1.0.0", "1.1.0", "1.2.0"])
def test_pairs_with_predecessor(_):
    cand, prev = pair_versions("npm", "demo", "1.2.0")
    assert prev["version"] == "1.1.0"


@patch("backend.registry.version_pairer.list_versions", return_value=["1.0.0"])
def test_first_release_has_no_predecessor(_):
    _, prev = pair_versions("pypi", "demo", "1.0.0")
    assert prev is None
