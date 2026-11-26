import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_password_module_strength_and_k_anonymity_with_mocked_hibp():
    """Runs tests/js/password.test.mjs: entropy estimator + SHA-1 prefix k-anonymity against a mocked HIBP."""
    p = subprocess.run(["node", str(ROOT / "tests/js/password.test.mjs")], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "JS_OK" in p.stdout
