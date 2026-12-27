from packagesentinel.registry.npm import NpmRegistry
from packagesentinel.registry.pypi import PyPIRegistry


class RegistryCollector:
    """Common cross-ecosystem registry entry point."""
    def resolve(self, ecosystem: str, package: str, version: str | None = None):
        if ecosystem == "npm":
            return NpmRegistry().resolve_pair(package, version)
        if ecosystem == "pypi":
            return PyPIRegistry().resolve_pair(package, version)
        raise ValueError("ecosystem must be 'npm' or 'pypi'")
