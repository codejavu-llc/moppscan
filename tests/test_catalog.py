from __future__ import annotations

from moppscan.payloads.validate import validate_catalogs


def test_public_catalog_contract():
    assert validate_catalogs() == []
