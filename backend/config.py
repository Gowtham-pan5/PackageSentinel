"""Central configuration for PackageSentinel."""
import os

DATABASE_URL = os.getenv("PS_DATABASE_URL", "sqlite:///./packagesentinel.db")
NPM_REGISTRY_URL = "https://registry.npmjs.org"
PYPI_REGISTRY_URL = "https://pypi.org/pypi"

SANDBOX_TIMEOUT_SECONDS = int(os.getenv("PS_SANDBOX_TIMEOUT", "180"))
REPORTS_DIR = os.getenv("PS_REPORTS_DIR", "reports/json")
MODEL_PATH = "models/random_forest.pkl"
FEATURE_SCHEMA_PATH = "models/feature_schema.json"

# Gate thresholds (to be tuned after pilot)
BLOCK_THRESHOLD = 0.8
REVIEW_THRESHOLD = 0.4
