"""End-to-end integration tests using a controlled local HTTP server and mocks."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import requests

import auditor
from modules.http_analyzer import HTTPFetchError, create_session, fetch_single


class _DemoHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/redirect-to-secret":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
            return
        if self.path == "/hop":
            self.send_response(301)
            self.send_header("Location", "/final")
            self.end_headers()
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header(
            "Set-Cookie",
            "sessionid=LOCAL_TEST_SECRET_DO_NOT_LEAK; HttpOnly; SameSite=Lax; Path=/",
        )
        self.end_headers()
        self.wfile.write(b"<html><body>Local test server</body></html>")

    def log_message(self, format: str, *args) -> None:
        return  # Silence test server output.


def _start_server() -> tuple[ThreadingHTTPServer, int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _DemoHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def test_cli_blocks_localhost_by_default() -> None:
    exit_code = auditor.main(["http://127.0.0.1:8080/"])
    assert exit_code == 2


def test_cli_end_to_end_local_server_all_formats(tmp_path: Path) -> None:
    server, port = _start_server()
    try:
        exit_code = auditor.main(
            [
                f"http://127.0.0.1:{port}/hop",
                "--allow-private",
                "--format",
                "all",
                "--output",
                str(tmp_path),
                "--filename",
                "local_audit",
                "--no-color",
            ]
        )
    finally:
        server.shutdown()
        server.server_close()

    assert exit_code == 0
    json_path = tmp_path / "local_audit.json"
    html_path = tmp_path / "local_audit.html"
    assert json_path.exists()
    assert html_path.exists()

    json_text = json_path.read_text(encoding="utf-8")
    html_text = html_path.read_text(encoding="utf-8")
    assert "LOCAL_TEST_SECRET_DO_NOT_LEAK" not in json_text
    assert "LOCAL_TEST_SECRET_DO_NOT_LEAK" not in html_text

    data = json.loads(json_text)
    assert data["http_status"]["status_code"] == 200
    assert data["redirect_analysis"]["redirect_count"] == 1
    assert data["cookies"][0]["value"] == "[REDACTED]"


def test_http_fetch_timeout_and_connection_error_handled() -> None:
    session = create_session()
    try:
        with patch.object(session, "get", side_effect=requests.exceptions.ReadTimeout("slow")):
            try:
                fetch_single(session, "https://example.com/", timeout=0.5)
                assert False, "Expected HTTPFetchError"
            except HTTPFetchError as exc:
                assert exc.is_timeout is True

        with patch.object(session, "get", side_effect=requests.exceptions.ConnectionError("refused")):
            try:
                fetch_single(session, "https://example.com/", timeout=0.5)
                assert False, "Expected HTTPFetchError"
            except HTTPFetchError as exc:
                assert "Failed to connect" in str(exc)
    finally:
        session.close()
