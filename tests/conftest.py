"""Test bootstrap.

The fake ``binaryninja`` package must be importable before anything imports
the plugin, so its directory goes to the front of ``sys.path`` here, at
conftest import time, and any real ``binaryninja`` modules already imported
are dropped.  The repository root (which contains the plugin package) and this
directory (for helper modules) follow.
"""

from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FAKE_BN = os.path.join(HERE, "fake_binaryninja")

for _name in [module for module in sys.modules if module == "binaryninja" or module.startswith("binaryninja.")]:
    del sys.modules[_name]
for _path in (HERE, ROOT, FAKE_BN):
    if _path in sys.path:
        sys.path.remove(_path)
    sys.path.insert(0, _path)

import binaryninja  # noqa: E402  (must resolve to the fake package)
import pytest  # noqa: E402

assert os.path.dirname(os.path.dirname(os.path.abspath(binaryninja.__file__))) == FAKE_BN, (
    "tests must run against tests/fake_binaryninja, not a real Binary Ninja installation"
)


@pytest.fixture(autouse=True)
def _fresh_state():
    """Reset the fake API and the plugin's module-level caches around every test."""
    from net_order import bn_adapter

    binaryninja._reset()
    bn_adapter.REGISTRY.clear()
    bn_adapter._UNRECORDED_BASES.clear()
    bn_adapter.OPTIONS.invalidate()
    bn_adapter._RENDERER.clear()
    bn_adapter._ERRORS["count"] = 0
    bn_adapter._LAST_WARNINGS[0] = ()
    yield
    binaryninja._reset()
    bn_adapter.REGISTRY.clear()
    bn_adapter._UNRECORDED_BASES.clear()
    bn_adapter.OPTIONS.invalidate()
    bn_adapter._RENDERER.clear()


@pytest.fixture
def bn():
    return binaryninja
