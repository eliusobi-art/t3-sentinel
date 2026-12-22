"""The Terminal 3 bridge must be honest: no SDK, no verdict."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sentinel.t3 import T3Gateway


def test_status_reports_what_is_missing():
    gateway = T3Gateway(node_modules="")
    status = gateway.status()
    assert status["bridge_present"] is True
    assert status["sdk_present"] is False
    assert status["configured"] is False


def test_calls_without_sdk_are_not_configured():
    gateway = T3Gateway(node_modules="")
    result = gateway.whoami()
    assert result["status"] in ("not_configured", "error")
    assert "result" not in result
