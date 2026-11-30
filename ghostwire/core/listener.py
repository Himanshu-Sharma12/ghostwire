"""CDP Network Listener module for GhostWire.
Captures live browser HTTP/GraphQL traffic directly from Chrome/Chromium
via the Chrome DevTools Protocol (CDP) WebSocket, eliminating the need to
manually export HAR files from DevTools.
"""

import asyncio
import base64
import json
import logging
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union
from urllib.parse import parse_qs, urlparse

import httpx

try:
    import websockets
except ImportError:
    websockets = None

from .models import CapturedTransaction

logger = logging.getLogger(__name__)


def transactions_to_har_dict(transactions: List[CapturedTransaction], creator_version: str = "0.3.0") -> dict:
    """Converts a list of CapturedTransaction instances to a valid HAR 1.2 dictionary."""
    entries = []
    for tx in transactions:
        req_headers = [{"name": k, "value": v} for k, v in tx.request_headers.items()]
        res_headers = [{"name": k, "value": v} for k, v in tx.response_headers.items()]

        req_body_text = ""
        if tx.request_body is not None:
            if isinstance(tx.request_body, (dict, list)):
                req_body_text = json.dumps(tx.request_body)
            else:
                req_body_text = str(tx.request_body)

        res_body_text = ""
        if tx.response_body is not None:
            if isinstance(tx.response_body, (dict, list)):
                res_body_text = json.dumps(tx.response_body)
            else:
                res_body_text = str(tx.response_body)

        entry = {
            "startedDateTime": "2026-11-30T00:00:00.000Z",
            "time": tx.time_ms or 50.0,
            "request": {
                "method": tx.method,
                "url": tx.url,
                "httpVersion": "HTTP/1.1",
                "headers": req_headers,
                "queryString": [],
                "cookies": [],
                "headersSize": -1,
                "bodySize": len(req_body_text.encode("utf-8")) if req_body_text else 0,
            },
            "response": {
                "status": tx.status_code,
                "statusText": "OK" if 200 <= tx.status_code < 400 else "Error",
                "httpVersion": "HTTP/1.1",
                "headers": res_headers,
                "cookies": [],
                "content": {
                    "size": len(res_body_text.encode("utf-8")) if res_body_text else 0,
                    "mimeType": tx.response_content_type or "application/json",
                    "text": res_body_text,
                },
                "redirectURL": "",
                "headersSize": -1,
                "bodySize": len(res_body_text.encode("utf-8")) if res_body_text else 0,
            },
            "cache": {},
            "timings": {"send": 0, "wait": tx.time_ms or 50.0, "receive": 0},
        }

        if req_body_text:
            entry["request"]["postData"] = {
                "mimeType": tx.request_content_type or "application/json",
                "text": req_body_text,
            }

        entries.append(entry)

    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "GhostWire", "version": creator_version},
            "pages": [],
            "entries": entries,
        }
    }


class CdpNetworkListener:
    def __init__(self, host: str = "127.0.0.1", port: int = 9222, target_filter: Optional[str] = None):
        self.host = host
        self.port = port
        self.target_filter = target_filter
        self._msg_id = 0

    def _next_id(self) -> int:
        self._msg_id += 1
        return self._msg_id

    def get_cdp_targets(self) -> List[Dict[str, Any]]:
        """Queries the Chrome debugging endpoint for active targets."""
        url = f"http://{self.host}:{self.port}/json"
        try:
            with httpx.Client(timeout=3.0) as client:
                res = client.get(url)
                res.raise_for_status()
                return res.json()
        except Exception as e:
            raise ConnectionError(
                f"Could not connect to Chrome DevTools Protocol at http://{self.host}:{self.port}/json.\n"
                f"Make sure Chrome was launched with remote debugging enabled:\n"
                f"  macOS:   /Applications/Google\\ Chrome.app/Contents/MacOS/Google\\ Chrome --remote-debugging-port={self.port}\n"
                f"  Linux:   google-chrome --remote-debugging-port={self.port}\n"
                f"  Windows: chrome.exe --remote-debugging-port={self.port}\n"
                f"Details: {e}"
            )

    def find_target_ws_url(self) -> str:
        """Finds the WebSocket debugger URL of the target page tab."""
        targets = self.get_cdp_targets()
        pages = [t for t in targets if t.get("type") == "page"]
        if not pages:
            pages = [t for t in targets if t.get("webSocketDebuggerUrl")]

        if not pages:
            raise RuntimeError(f"No inspectable pages found at http://{self.host}:{self.port}/json")

        if self.target_filter:
            for p in pages:
                if self.target_filter.lower() in p.get("url", "").lower() or self.target_filter.lower() in p.get("title", "").lower():
                    return p["webSocketDebuggerUrl"]

        # Default to first available page
        return pages[0]["webSocketDebuggerUrl"]

    async def listen_ws(
        self,
        ws_url: str,
        duration: Optional[float] = None,
        max_requests: Optional[int] = None,
        on_transaction: Optional[Callable[[CapturedTransaction], None]] = None,
    ) -> List[CapturedTransaction]:
        """Connects to the Chrome CDP WebSocket, enables Network domain, and collects transactions."""
        if websockets is None:
            raise RuntimeError("The 'websockets' package is required for live capture. Run: pip install websockets")

        transactions: List[CapturedTransaction] = []
        inflight_requests: Dict[str, Dict[str, Any]] = {}
        pending_responses: Dict[int, str] = {}  # msg_id -> requestId

        async with websockets.connect(ws_url, max_size=20 * 1024 * 1024) as ws:
            enable_msg = {
                "id": self._next_id(),
                "method": "Network.enable",
                "params": {"maxTotalBufferSize": 100000000, "maxResourceBufferSize": 15000000},
            }
            await ws.send(json.dumps(enable_msg))

            loop = asyncio.get_running_loop()
            end_time = loop.time() + duration if duration else None

            while True:
                if duration and loop.time() >= end_time:
                    break
                if max_requests and len(transactions) >= max_requests:
                    break

                timeout = min(0.5, end_time - loop.time()) if end_time else 0.5
                try:
                    raw_msg = await asyncio.wait_for(ws.recv(), timeout=timeout)
                except asyncio.TimeoutError:
                    continue
                except asyncio.CancelledError:
                    break

                try:
                    msg = json.loads(raw_msg)
                except Exception:
                    continue

                msg_id = msg.get("id")
                if msg_id in pending_responses:
                    req_id = pending_responses.pop(msg_id)
                    result = msg.get("result", {})
                    body_text = result.get("body", "")
                    if result.get("base64Encoded"):
                        try:
                            body_text = base64.b64decode(body_text).decode("utf-8", errors="replace")
                        except Exception:
                            pass

                    if req_id in inflight_requests:
                        req_data = inflight_requests.pop(req_id)
                        tx = self._build_transaction(req_data, body_text)
                        if tx:
                            transactions.append(tx)
                            if on_transaction:
                                on_transaction(tx)
                    continue

                method = msg.get("method")
                params = msg.get("params", {})

                if method == "Network.requestWillBeSent":
                    req_id = params.get("requestId")
                    req = params.get("request", {})
                    if req_id and req:
                        inflight_requests[req_id] = {
                            "method": req.get("method", "GET").upper(),
                            "url": req.get("url", ""),
                            "request_headers": req.get("headers", {}),
                            "postData": req.get("postData"),
                            "timestamp": params.get("timestamp", 0.0),
                        }

                elif method == "Network.responseReceived":
                    req_id = params.get("requestId")
                    res = params.get("response", {})
                    if req_id in inflight_requests:
                        inflight_requests[req_id].update({
                            "status": res.get("status", 200),
                            "response_headers": res.get("headers", {}),
                            "mimeType": res.get("mimeType", ""),
                            "res_timestamp": params.get("timestamp", 0.0),
                        })

                elif method == "Network.loadingFinished":
                    req_id = params.get("requestId")
                    if req_id in inflight_requests:
                        body_msg_id = self._next_id()
                        pending_responses[body_msg_id] = req_id
                        body_req = {
                            "id": body_msg_id,
                            "method": "Network.getResponseBody",
                            "params": {"requestId": req_id},
                        }
                        try:
                            await ws.send(json.dumps(body_req))
                        except Exception:
                            req_data = inflight_requests.pop(req_id)
                            tx = self._build_transaction(req_data, "")
                            if tx:
                                transactions.append(tx)
                                if on_transaction:
                                    on_transaction(tx)

                elif method == "Network.loadingFailed":
                    req_id = params.get("requestId")
                    if req_id in inflight_requests:
                        inflight_requests.pop(req_id, None)

        return transactions

    def _build_transaction(self, req_data: Dict[str, Any], body_text: str) -> Optional[CapturedTransaction]:
        url = req_data.get("url", "")
        if not url.startswith("http://") and not url.startswith("https://"):
            return None

        parsed = urlparse(url)
        query_params = parse_qs(parsed.query)

        post_data = req_data.get("postData")
        req_body = None
        req_ct = None
        if post_data:
            req_ct = req_data.get("request_headers", {}).get("content-type") or req_data.get("request_headers", {}).get("Content-Type")
            try:
                req_body = json.loads(post_data)
            except Exception:
                req_body = post_data

        res_body = None
        res_ct = req_data.get("mimeType") or req_data.get("response_headers", {}).get("content-type", "")
        if body_text:
            try:
                res_body = json.loads(body_text)
            except Exception:
                res_body = body_text

        t1 = req_data.get("timestamp", 0.0)
        t2 = req_data.get("res_timestamp", 0.0)
        time_ms = max(10.0, (t2 - t1) * 1000.0) if (t2 and t1 and t2 >= t1) else 50.0

        return CapturedTransaction(
            method=req_data.get("method", "GET"),
            url=url,
            status_code=req_data.get("status", 200),
            request_headers={k.lower(): str(v) for k, v in req_data.get("request_headers", {}).items()},
            request_body=req_body,
            request_content_type=req_ct,
            response_headers={k.lower(): str(v) for k, v in req_data.get("response_headers", {}).items()},
            response_body=res_body,
            response_content_type=res_ct,
            query_params=query_params,
            time_ms=time_ms,
        )

    def export_har(self, transactions: List[CapturedTransaction], file_path: Union[str, Path]) -> Path:
        """Exports captured transactions as a standard .har file."""
        path = Path(file_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        har_data = transactions_to_har_dict(transactions)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(har_data, f, indent=2)
        return path
