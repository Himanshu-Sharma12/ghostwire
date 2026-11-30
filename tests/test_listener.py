"""Tests for CdpNetworkListener and live capture functionality."""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from ghostwire.core.listener import CdpNetworkListener, transactions_to_har_dict
from ghostwire.core.models import CapturedTransaction
from ghostwire.core.parser import HarParser


def _sample_tx(url: str = "https://api.example.com/v1/users/42", method: str = "GET") -> CapturedTransaction:
    return CapturedTransaction(
        method=method,
        url=url,
        status_code=200,
        request_headers={"authorization": "Bearer dummy_token", "accept": "application/json"},
        request_body={"name": "Alice"} if method == "POST" else None,
        request_content_type="application/json" if method == "POST" else None,
        response_headers={"content-type": "application/json"},
        response_body={"id": 42, "name": "Alice"},
        response_content_type="application/json",
        query_params={"limit": ["10"]},
        time_ms=45.0,
    )


def test_transactions_to_har_dict():
    tx1 = _sample_tx(method="GET")
    tx2 = _sample_tx(method="POST")

    har_dict = transactions_to_har_dict([tx1, tx2])
    assert "log" in har_dict
    assert har_dict["log"]["version"] == "1.2"
    assert len(har_dict["log"]["entries"]) == 2

    entry0 = har_dict["log"]["entries"][0]
    assert entry0["request"]["method"] == "GET"
    assert entry0["request"]["url"] == "https://api.example.com/v1/users/42"
    assert entry0["response"]["status"] == 200
    assert "Alice" in entry0["response"]["content"]["text"]

    entry1 = har_dict["log"]["entries"][1]
    assert entry1["request"]["method"] == "POST"
    assert "postData" in entry1["request"]
    assert "Alice" in entry1["request"]["postData"]["text"]


def test_listener_export_har_round_trip(tmp_path):
    txs = [_sample_tx(method="GET"), _sample_tx(method="POST")]
    listener = CdpNetworkListener()
    out_file = listener.export_har(txs, tmp_path / "live_capture.har")

    assert out_file.exists()
    # Ensure HarParser can parse this generated HAR without errors
    parser = HarParser()
    kept, stats = parser.parse_file(out_file)
    assert len(kept) == 2
    assert kept[0].method == "GET"
    assert kept[1].method == "POST"
    assert stats["total_entries"] == 2


def test_listener_find_target_ws_url():
    fake_targets = [
        {
            "id": "1",
            "type": "background_page",
            "title": "Extension",
            "url": "chrome-extension://abc",
            "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/1",
        },
        {
            "id": "2",
            "type": "page",
            "title": "Dashboard - Example",
            "url": "https://app.example.com/dashboard",
            "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/2",
        },
        {
            "id": "3",
            "type": "page",
            "title": "Docs - Example",
            "url": "https://docs.example.com",
            "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/3",
        },
    ]

    listener = CdpNetworkListener(host="127.0.0.1", port=9222)
    with patch.object(listener, "get_cdp_targets", return_value=fake_targets):
        # Default should pick first page target
        ws_url = listener.find_target_ws_url()
        assert ws_url == "ws://127.0.0.1:9222/devtools/page/2"

        # Filter by URL
        listener.target_filter = "docs"
        ws_url = listener.find_target_ws_url()
        assert ws_url == "ws://127.0.0.1:9222/devtools/page/3"


def test_listener_build_transaction():
    listener = CdpNetworkListener()
    req_data = {
        "method": "POST",
        "url": "https://api.mysite.com/items?filter=new",
        "request_headers": {"Content-Type": "application/json", "Authorization": "Token 123"},
        "postData": json.dumps({"title": "New Item"}),
        "status": 201,
        "response_headers": {"content-type": "application/json"},
        "mimeType": "application/json",
        "timestamp": 100.0,
        "res_timestamp": 100.08,
    }
    body_text = json.dumps({"id": 101, "title": "New Item"})

    tx = listener._build_transaction(req_data, body_text)
    assert tx is not None
    assert tx.method == "POST"
    assert tx.url == "https://api.mysite.com/items?filter=new"
    assert tx.status_code == 201
    assert tx.request_body == {"title": "New Item"}
    assert tx.response_body == {"id": 101, "title": "New Item"}
    assert tx.query_params == {"filter": ["new"]}
    assert 70.0 <= tx.time_ms <= 90.0
