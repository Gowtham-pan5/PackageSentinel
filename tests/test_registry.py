import pytest
from backend.registry.registry_collector import get_client


def test_supported_ecosystems():
    assert get_client("npm") is not None
    assert get_client("pypi") is not None


def test_unsupported_ecosystem():
    with pytest.raises(ValueError):
        get_client("maven")
