"""Hardened localhost-only interactive SOC dashboard server for Web-Application-VAPT."""

from __future__ import annotations

import argparse
import html
import json
import mimetypes
import secrets
import subprocess
import sys
import time
import urllib.parse
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = Path(__file__).resolve().parent / "static"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MAX_READ_BYTES = 1024 * 1024  # 1 MiB text preview limit

PHASE_FILES: list[dict[str, str]] = [
    {"phase": "00 Overview", "label": "Project README", "path": "README.md"},
    {"phase": "01 Scope", "label": "Engagement Scope & Accounts", "path": "01-Scope/scope.md"},
    {"phase": "02 Recon", "label": "Endpoints & Headers Map", "path": "02-Reconnaissance/endpoints.md"},
    {"phase": "02 Recon", "label": "Nmap Scan Artifact", "path": "02-Reconnaissance/juice-shop-targeted.nmap"},
    {"phase": "03 ZAP Scan", "label": "Baseline Triage Log", "path": "03-ZAP-Scanning/README.md"},
    {"phase": "03 ZAP Scan", "label": "Screenshot Guide", "path": "03-ZAP-Scanning/screenshots/README.md"},
    {"phase": "04 Manual", "label": "Vulnerability Validation", "path": "04-Manual-Testing/vulnerability-validation.md"},
    {"phase": "04 Manual", "label": "Evidence Sanitization Rules", "path": "04-Manual-Testing/evidence/README.md"},
    {"phase": "05 Burp Suite", "label": "Proxy & Repeater Log", "path": "05-Burp-Suite/testing-notes.md"},
    {"phase": "06 Remediation", "label": "Security Fixes Guide", "path": "06-Remediation/security-fixes.md"},
    {"phase": "07 Rescanning", "label": "Rescanning Matrix", "path": "07-Rescanning/README.md"},
    {"phase": "08 Final Report", "label": "Report Generator README", "path": "08-Final-Report/README.md"},
    {"phase": "08 Final Report", "label": "CVSS v3.1 Guide", "path": "08-Final-Report/cvss-assessment-guide.md"},
    {"phase": "08 Final Report", "label": "Findings Structured JSON", "path": "08-Final-Report/findings-data.json"},
    {"phase": "08 Final Report", "label": "Hardened PDF Generator", "path": "08-Final-Report/generate_pdf.py"},
    {"phase": "QA & Security", "label": "Automated Test Suite", "path": "tests/test_vapt_repo.py"},
]

ALLOWED_ACTIONS: dict[str, list[str]] = {
    "validate": [sys.executable, "08-Final-Report/generate_pdf.py", "--validate-only"],
    "test": [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
    "generate": [sys.executable, "08-Final-Report/generate_pdf.py"],
}


def safe_repo_path(rel_path: str, *, allow_dir: bool = False) -> Path | None:
    """Resolve a relative path strictly inside REPO_ROOT, blocking traversal, dotfiles, and symlinks."""
    cleaned = urllib.parse.unquote(rel_path).lstrip("/").replace("\\", "/")
    if not cleaned or "\x00" in cleaned:
        return None
    parts = [p for p in cleaned.split("/") if p]
    if not parts or any(p.startswith(".") or p == ".." for p in parts):
        return None
    candidate = (REPO_ROOT / Path(*parts)).resolve()
    if not candidate.is_relative_to(REPO_ROOT) or candidate == REPO_ROOT:
        return None
    if candidate.is_symlink() or not candidate.exists():
        return None
    if candidate.is_dir() and not allow_dir:
        return None
    return candidate


def safe_static_path(rel_path: str) -> Path | None:
    """Serve only allowlisted CSS/JS assets from dashboard/static."""
    cleaned = rel_path.lstrip("/").replace("\\", "/")
    if not cleaned or "\x00" in cleaned or "/" in cleaned or cleaned.startswith("."):
        return None
    candidate = (STATIC_DIR / cleaned).resolve()
    if not candidate.is_relative_to(STATIC_DIR) or candidate.is_symlink() or not candidate.is_file():
        return None
    if candidate.suffix.lower() not in {".css", ".js"}:
        return None
    return candidate


def build_overview_payload() -> dict[str, Any]:
    """Assemble live metadata, findings, phases, and artifact stats from the repository."""
    findings_path = REPO_ROOT / "08-Final-Report" / "findings-data.json"
    pdf_path = REPO_ROOT / "08-Final-Report" / "VAPT-Final-Report.pdf"
    zap_path = REPO_ROOT / "03-ZAP-Scanning" / "Before-Remediation-Report.html"
    evidence_dir = REPO_ROOT / "04-Manual-Testing" / "evidence"

    report_data = json.loads(findings_path.read_text(encoding="utf-8"))
    evidence_images = sorted(
        f"04-Manual-Testing/evidence/{p.name}"
        for p in evidence_dir.iterdir()
        if p.is_file() and p.suffix.lower() in {".jpg", ".jpeg", ".png"}
    ) if evidence_dir.is_dir() else []

    pdf_stat = pdf_path.stat() if pdf_path.is_file() else None
    zap_stat = zap_path.stat() if zap_path.is_file() else None

    available_files = [
        item for item in PHASE_FILES if (REPO_ROOT / item["path"]).is_file()
    ]

    return {
        "repo_name": REPO_ROOT.name,
        "repo_root": REPO_ROOT.name,
        "metadata": report_data.get("metadata", {}),
        "executive_summary": report_data.get("executive_summary", ""),
        "before_after_comparison": report_data.get("before_after_comparison", []),
        "findings": report_data.get("findings", []),
        "phase_files": available_files,
        "evidence_images": evidence_images,
        "artifacts": {
            "pdf": {
                "path": "08-Final-Report/VAPT-Final-Report.pdf",
                "exists": pdf_stat is not None,
                "size_bytes": pdf_stat.st_size if pdf_stat else 0,
                "modified_utc": datetime.fromtimestamp(pdf_stat.st_mtime, tz=timezone.utc).isoformat()
                if pdf_stat
                else None,
            },
            "zap_html": {
                "path": "03-ZAP-Scanning/Before-Remediation-Report.html",
                "exists": zap_stat is not None,
                "size_bytes": zap_stat.st_size if zap_stat else 0,
            },
        },
        "security_posture": {
            "bind_host": DEFAULT_HOST,
            "csp": "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'self' blob:",
            "csrf_protection": "Per-boot random token + Origin/Host allowlist",
            "xss_protection": "Zero inline scripts + textContent DOM rendering + nosniff",
        },
    }


def make_handler_class(port: int, csrf_token: str, *, quiet: bool = False) -> type[BaseHTTPRequestHandler]:
    """Create a request handler class bound to a specific port and per-boot CSRF token."""
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    allowed_origins = {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}

    class DashboardHandler(BaseHTTPRequestHandler):
        server_version = "VAPTOpsDeck/2.0"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:
            if quiet:
                return
            sys.stdout.write(f"[{self.log_date_time_string()}] {self.address_string()} {fmt % args}\n")
            sys.stdout.flush()

        def _send_security_headers(self, content_type: str, length: int, *, allow_inline_style: bool = False) -> None:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            style_src = "'self' 'unsafe-inline'" if allow_inline_style else "'self'"
            self.send_header(
                "Content-Security-Policy",
                (
                    f"default-src 'self'; script-src 'self'; style-src {style_src}; "
                    "img-src 'self' data:; object-src 'self' blob:; frame-src 'self' blob:; "
                    "connect-src 'self'; frame-ancestors 'self'; form-action 'self'; base-uri 'self'"
                ),
            )

        def _send_bytes(
            self,
            status: HTTPStatus,
            body: bytes,
            content_type: str,
            *,
            allow_inline_style: bool = False,
        ) -> None:
            self.send_response(status)
            self._send_security_headers(content_type, len(body), allow_inline_style=allow_inline_style)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_bytes(status, raw, "application/json; charset=utf-8")

        def _drain_small_body(self) -> None:
            """Drain small POST bodies so closing the socket on 4xx avoids TCP RST on Windows."""
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            if 0 < length <= 4096:
                self.rfile.read(length)
            self.close_connection = True

        def _validate_host(self) -> bool:
            host = self.headers.get("Host", "")
            if host not in allowed_hosts:
                self._drain_small_body()
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden Host header"})
                return False
            return True

        def _validate_post_csrf(self) -> bool:
            origin = self.headers.get("Origin", "")
            token = self.headers.get("X-CSRF-Token", "")
            if origin not in allowed_origins:
                self._drain_small_body()
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden or missing Origin header"})
                return False
            if not token or not secrets.compare_digest(token, csrf_token):
                self._drain_small_body()
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid CSRF token"})
                return False
            return True

        def do_GET(self) -> None:
            if not self._validate_host():
                return

            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path in ("/", "/index.html"):
                index_file = STATIC_DIR / "index.html"
                if not index_file.is_file():
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Dashboard index.html missing"})
                    return
                rendered = index_file.read_text(encoding="utf-8").replace("__CSRF_TOKEN__", html.escape(csrf_token, quote=True))
                self._send_bytes(HTTPStatus.OK, rendered.encode("utf-8"), "text/html; charset=utf-8")
                return

            if path.startswith("/static/"):
                asset = safe_static_path(path[len("/static/") :])
                if not asset:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Static asset not found"})
                    return
                ctype = "text/css; charset=utf-8" if asset.suffix == ".css" else "application/javascript; charset=utf-8"
                self._send_bytes(HTTPStatus.OK, asset.read_bytes(), ctype)
                return

            if path == "/api/overview":
                self._send_json(HTTPStatus.OK, build_overview_payload())
                return

            if path == "/api/file":
                qs = urllib.parse.parse_qs(parsed.query)
                rel = qs.get("path", [""])[0]
                target = safe_repo_path(rel)
                if not target or not target.is_file():
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "File not found"})
                    return
                if target.stat().st_size > MAX_READ_BYTES:
                    self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "File exceeds preview limit"})
                    return
                text = target.read_text(encoding="utf-8", errors="replace")
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "path": rel,
                        "size_bytes": target.stat().st_size,
                        "line_count": len(text.splitlines()),
                        "content": text,
                    },
                )
                return

            if path == "/view":
                qs = urllib.parse.parse_qs(parsed.query)
                rel = qs.get("path", [""])[0]
                target = safe_repo_path(rel)
                if not target or not target.is_file():
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "File not found"})
                    return
                text = target.read_text(encoding="utf-8", errors="replace")
                body = (
                    f"<!doctype html><html><head><meta charset='utf-8'><title>{html.escape(rel)}</title>"
                    "<link rel='stylesheet' href='/static/styles.css'></head>"
                    "<body class='doc-fallback'><main class='doc-shell'>"
                    "<p><a href='/'>&larr; Back to VAPT Command Deck</a></p>"
                    f"<h2>{html.escape(rel)}</h2><pre class='code-view'>{html.escape(text)}</pre>"
                    "</main></body></html>"
                ).encode("utf-8")
                self._send_bytes(HTTPStatus.OK, body, "text/html; charset=utf-8")
                return

            target = safe_repo_path(path, allow_dir=True)
            if not target:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Resource not found"})
                return

            if target.is_dir():
                items = sorted(p.name + ("/" if p.is_dir() else "") for p in target.iterdir() if not p.name.startswith("."))
                base = path.rstrip("/")
                links = "".join(
                    f'<li><a href="{html.escape(base + "/" + item, quote=True)}">{html.escape(item)}</a></li>'
                    for item in items
                )
                body = (
                    f"<!doctype html><html><head><meta charset='utf-8'><title>{html.escape(path)}</title>"
                    "<link rel='stylesheet' href='/static/styles.css'></head>"
                    "<body class='doc-fallback'><main class='doc-shell'>"
                    "<p><a href='/'>&larr; Back to VAPT Command Deck</a></p>"
                    f"<h2>{html.escape(path)}</h2><ul>{links}</ul>"
                    "</main></body></html>"
                ).encode("utf-8")
                self._send_bytes(HTTPStatus.OK, body, "text/html; charset=utf-8")
                return

            mime, _ = mimetypes.guess_type(str(target))
            ctype = mime or "application/octet-stream"
            if ctype.startswith("text/") or ctype == "application/json":
                ctype = f"{ctype}; charset=utf-8"
            # Allow inline styles only when serving static OWASP ZAP report HTML.
            allow_zap_inline_style = target.suffix.lower() == ".html"
            self._send_bytes(HTTPStatus.OK, target.read_bytes(), ctype, allow_inline_style=allow_zap_inline_style)

        def do_POST(self) -> None:
            if not self._validate_host() or not self._validate_post_csrf():
                return

            if self.path != "/api/action":
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown POST endpoint"})
                return

            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
                return
            if length <= 0 or length > 4096:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid request payload size"})
                return

            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
                return

            action = payload.get("action") if isinstance(payload, dict) else None
            if action not in ALLOWED_ACTIONS:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Unsupported action"})
                return

            started = time.perf_counter()
            proc = subprocess.run(
                ALLOWED_ACTIONS[action],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                timeout=30,
                shell=False,
            )
            elapsed_ms = round((time.perf_counter() - started) * 1000)
            pdf_file = REPO_ROOT / "08-Final-Report" / "VAPT-Final-Report.pdf"
            self._send_json(
                HTTPStatus.OK,
                {
                    "action": action,
                    "ok": proc.returncode == 0,
                    "exit_code": proc.returncode,
                    "duration_ms": elapsed_ms,
                    "stdout": proc.stdout,
                    "stderr": proc.stderr,
                    "pdf_size_bytes": pdf_file.stat().st_size if pdf_file.is_file() else 0,
                },
            )

    return DashboardHandler


def create_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> tuple[ThreadingHTTPServer, str]:
    """Instantiate a hardened ThreadingHTTPServer and return (server, csrf_token)."""
    token = secrets.token_urlsafe(32)
    server = ThreadingHTTPServer((host, port), make_handler_class(port, token))
    return server, token


def main() -> int:
    parser = argparse.ArgumentParser(description="Run VAPT Command Deck local server.")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()

    server, _ = create_server(host=args.host, port=args.port)
    print(f"VAPT Command Deck live at http://{args.host}:{args.port}/ (also http://localhost:{args.port}/)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
