"""archytan-lite/lite_client.py must be the published client, byte for byte."""

import hashlib
from pathlib import Path

import pytest

from conftest import PLUGIN_DIR

# archytan_lite/client.py in archytan-lite 2.2.0 on PyPI.
PUBLISHED_SHA256 = "7c8f7c79b8e91985f14314aa5b3e9fe6475746b71ce1a21b58660215cf42b33a"


def test_vendored_client_is_the_published_2_2_0_file():
    data = (PLUGIN_DIR / "lite_client.py").read_bytes()
    assert hashlib.sha256(data).hexdigest() == PUBLISHED_SHA256


def test_matches_the_installed_package_when_present():
    archytan_lite = pytest.importorskip("archytan_lite")
    installed = Path(archytan_lite.__file__).parent / "client.py"
    assert installed.read_bytes() == (PLUGIN_DIR / "lite_client.py").read_bytes()
