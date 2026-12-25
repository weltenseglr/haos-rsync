"""Small authenticated-by-ingress HTTP API and static UI server."""

from __future__ import annotations

import json
import logging
import mimetypes
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .models import AppError, ValidationError
from .scheduler import upcoming_runs
from .services import AppService

LOGGER = logging.getLogger("guided_rsync.web")
MAX_BODY_SIZE = 1_000_000


class IngressServer(ThreadingHTTPServer):
    """HTTP server accepting requests only from the Home Assistant ingress proxy."""

    daemon_threads = True

    def verify_request(self, request: Any, client_address: tuple[str, int]) -> bool:
        return client_address[0] == "172.30.32.2"


def make_handler(service: AppService, static_dir: Path) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "GuidedRsync/0.1"

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/api/state":
                state = service.store.read()
                self._json(
                    {
                        "roots": service.public_roots(),
                        "timezone": service.timezone,
                        "remotes": service.list_remotes(),
                        "jobs": service.list_jobs(),
                        "runs": list(reversed(state.get("runs", [])[-50:])),
                        "notices": state.get("notices", []),
                    }
                )
                return
            if parsed.path == "/api/paths":
                query = parse_qs(parsed.query)
                root_id = query.get("root", [""])[0]
                relative = query.get("path", [""])[0]
                try:
                    self._json({"entries": service.list_local_paths(root_id, relative)})
                except AppError as err:
                    self._error(err)
                return
            if parsed.path == "/api/schedule-preview":
                query = parse_qs(parsed.query)
                try:
                    self._json(
                        {
                            "runs": upcoming_runs(
                                query.get("cron", [""])[0],
                                query.get("timezone", [service.timezone])[0],
                            )
                        }
                    )
                except AppError as err:
                    self._error(err)
                return
            parts = parsed.path.rstrip("/").split("/")
            if len(parts) == 4 and parts[1:3] == ["api", "remotes"] and parts[3].endswith(".pub"):
                try:
                    remote_id = parts[3][:-4]
                    self._json({"public_key": service.public_key(remote_id)})
                except AppError as err:
                    self._error(err)
                return
            path = static_dir / (
                "index.html" if parsed.path in {"/", ""} else unquote(parsed.path).lstrip("/")
            )
            try:
                resolved = path.resolve(strict=True)
                resolved.relative_to(static_dir.resolve())
                content = resolved.read_bytes()
            except OSError, ValueError:
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            content_type = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; object-src 'none'; base-uri 'none'",
            )
            self.end_headers()
            self.wfile.write(content)

        def do_POST(self) -> None:
            path = urlparse(self.path).path.rstrip("/")
            try:
                body = self._body()
                if path == "/api/remotes":
                    self._json(service.create_remote(body), HTTPStatus.CREATED)
                    return
                if path == "/api/jobs":
                    self._json(service.save_job(body), HTTPStatus.CREATED)
                    return
                parts = path.split("/")
                if len(parts) == 5 and parts[1] == "api" and parts[2] == "remotes":
                    remote_id, action = parts[3], parts[4]
                    if action == "export-private-key":
                        key = service.export_private_key(remote_id)
                        content = json.dumps({"private_key": key}, separators=(",", ":")).encode()
                        self.send_response(HTTPStatus.OK)
                        self.send_header("Content-Type", "application/json; charset=utf-8")
                        self.send_header("Cache-Control", "no-store, private")
                        self.send_header("Pragma", "no-cache")
                        self.send_header("Content-Disposition", 'attachment; filename="ssh-private-key.json"')
                        self.send_header("X-Content-Type-Options", "nosniff")
                        self.send_header("Content-Length", str(len(content)))
                        self.end_headers()
                        self.wfile.write(content)
                    elif action == "discover-host-key":
                        self._json(service.discover_host_key(remote_id))
                    elif action == "confirm-host-key":
                        self._json(
                            service.confirm_host_key(
                                remote_id, str(body.get("candidate", "")), str(body.get("fingerprint", ""))
                            )
                        )
                    elif action == "test":
                        self._json(service.test_remote(remote_id))
                    elif action == "begin-key-rotation":
                        self._json(service.begin_key_rotation(remote_id))
                    elif action == "finish-key-rotation":
                        self._json(service.finish_key_rotation(remote_id))
                    elif action == "cancel-key-rotation":
                        service.cancel_key_rotation(remote_id)
                        self._json({"ok": True})
                    else:
                        self.send_error(HTTPStatus.NOT_FOUND)
                    return
                if len(parts) == 5 and parts[1] == "api" and parts[2] == "jobs":
                    job_id, action = parts[3], parts[4]
                    if action == "preview":
                        self._json(service.start_job(job_id, dry_run=True))
                    elif action == "run":
                        self._json(service.start_job(job_id, dry_run=bool(body.get("dry_run", False))))
                    else:
                        self.send_error(HTTPStatus.NOT_FOUND)
                    return
                self.send_error(HTTPStatus.NOT_FOUND)
            except AppError as err:
                self._error(err)
            except (ValueError, KeyError, TypeError) as err:
                self._json({"error": f"Invalid request: {err}"}, HTTPStatus.BAD_REQUEST)
            except Exception:
                LOGGER.exception("Unexpected request failure")
                self._json(
                    {"error": "The request could not be completed. Check the app log for details."},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )

        def do_PUT(self) -> None:
            parts = urlparse(self.path).path.rstrip("/").split("/")
            try:
                if len(parts) == 4 and parts[1:3] == ["api", "remotes"]:
                    self._json(service.update_remote(parts[3], self._body()))
                    return
                if len(parts) == 4 and parts[1:3] == ["api", "jobs"]:
                    value = self._body() | {"id": parts[3]}
                    self._json(service.save_job(value))
                    return
                self.send_error(HTTPStatus.NOT_FOUND)
            except AppError as err:
                self._error(err)

        def do_DELETE(self) -> None:
            parts = urlparse(self.path).path.rstrip("/").split("/")
            try:
                if len(parts) == 4 and parts[1:3] == ["api", "remotes"]:
                    service.delete_remote(parts[3])
                    self._json({"ok": True})
                    return
                if len(parts) == 4 and parts[1:3] == ["api", "jobs"]:
                    service.delete_job(parts[3])
                    self._json({"ok": True})
                    return
                self.send_error(HTTPStatus.NOT_FOUND)
            except AppError as err:
                self._error(err)

        def _body(self) -> dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as err:
                raise ValidationError("Request size is invalid.") from err
            if length < 0 or length > MAX_BODY_SIZE:
                raise ValidationError("Request is too large.")
            raw = self.rfile.read(length)
            try:
                value = json.loads(raw or b"{}")
            except json.JSONDecodeError as err:
                raise ValidationError("Request must contain valid JSON.") from err
            if not isinstance(value, dict):
                raise ValidationError("Request must be a JSON object.")
            return value

        def _json(self, value: Any, status: HTTPStatus = HTTPStatus.OK) -> None:
            content = json.dumps(value, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def _error(self, error: AppError) -> None:
            self._json({"error": str(error)}, HTTPStatus.BAD_REQUEST)

        def log_message(self, format_string: str, *args: Any) -> None:
            # URL/query values and request bodies can contain user-controlled path names.
            LOGGER.info("http request received from ingress proxy")

    return Handler


def run_http(service: AppService, static_dir: Path) -> None:
    server = IngressServer(("0.0.0.0", 8099), make_handler(service, static_dir))
    LOGGER.info("Ingress server listening on port 8099")
    server.serve_forever(poll_interval=0.5)
