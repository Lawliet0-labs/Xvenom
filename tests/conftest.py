import os
import tempfile

import pytest


@pytest.fixture(autouse=True)
def xvenom_home(monkeypatch):
    """Every test gets its own ~/.xvenom so nothing touches the real one."""
    with tempfile.TemporaryDirectory(prefix="xvenom-test-") as d:
        monkeypatch.setenv("XVENOM_HOME", d)
        yield d
        os.environ.pop("XVENOM_HOME", None)
