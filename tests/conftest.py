"""Pytest configuration for AirStrike tests."""

import sys
import pytest
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent.parent / "airstrike"))


@pytest.fixture(autouse=True)
def setup_test_environment():
    """Setup test environment."""
    # Ensure we're in the right directory
    yield
    # Cleanup after tests if needed


def pytest_configure(config):
    """Configure pytest."""
    config.addinivalue_line(
        "markers", "hardware: marks tests as requiring hardware"
    )
    config.addinivalue_line(
        "markers", "integration: marks tests as integration tests"
    )
    config.addinivalue_line(
        "markers", "slow: marks tests as slow running"
    )