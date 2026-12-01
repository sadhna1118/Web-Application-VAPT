"""Comprehensive functional, security, and repository-integrity tests for Web-Application-VAPT."""

from __future__ import annotations

import contextlib
import http.client
import importlib.util
import io
import json
import math
import re
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from reportlab.platypus import Paragraph

REPO_ROOT = Path(__file__).resolve().parent.parent
REPORT_DIR = REPO_ROOT / "08-Final-Report"
GENERATE_PDF_PATH = REPORT_DIR / "generate_pdf.py"
FINDINGS_DATA_PATH = REPORT_DIR / "findings-data.json"


def _load_generator_module():
    spec = importlib.util.spec_from_file_location("generate_pdf", GENERATE_PDF_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gp = _load_generator_module()


def _compute_cvss31_base(vector: str) -> float:
    """Compute official FIRST CVSS v3.1 base score from a CVSS:3.1 vector string."""
    av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    ac_map = {"L": 0.77, "H": 0.44}
    pr_u_map = {"N": 0.85, "L": 0.62, "H": 0.27}
    pr_c_map = {"N": 0.85, "L": 0.68, "H": 0.50}
    ui_map = {"N": 0.85, "R": 0.62}
    cia_map = {"N": 0.0, "L": 0.22, "H": 0.56}

    parts = dict(token.split(":", 1) for token in vector.split("/")[1:])
    scope = parts["S"]
    pr = (pr_c_map if scope == "C" else pr_u_map)[parts["PR"]]
    iss = 1.0 - (
        (1.0 - cia_map[parts["C"]])
        * (1.0 - cia_map[parts["I"]])
        * (1.0 - cia_map[parts["A"]])
    )
    impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    exploitability = 8.22 * av_map[parts["AV"]] * ac_map[parts["AC"]] * pr * ui_map[parts["UI"]]
    if impact <= 0:
        return 0.0
    raw_score = min(impact + exploitability, 10.0) if scope == "U" else min(1.08 * (impact + exploitability), 10.0)
    return math.ceil(round(raw_score * 100000) / 10000) / 10.0


def _sample_report_data() -> dict:
    return {
        "metadata": {
            "title": "Sample VAPT Report",
            "status": "Baseline",
            "report_date": "2026-12-01",
            "target_application": "Demo Lab",
            "target_url": "http://localhost:42000",
            "scanner_version": "ZAP 2.17.1",
            "methodology": "OWASP WSTG",
            "assessor": "Assessor",
        },
        "executive_summary": "Summary text.",
        "before_after_comparison": [
            {
                "control": "Control A",
                "before": "Open",
                "after": "Fixed",
                "status": "Closed",
            }
        ],
        "findings": [
            {
                "id": "VAPT-01",
                "title": "Sample Finding",
                "owasp_category": "A01:2021",
                "severity": "High",
                "cvss_score": "7.1",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
                "affected_component": "/rest/basket/1",
                "description": "Description text.",
                "impact": "Impact text.",
                "evidence": "Evidence text.",
                "recommendation": "Recommendation text.",
            }
        ],
    }


class TestGeneratePdfFunctions(unittest.TestCase):
    """Unit and security tests for 08-Final-Report/generate_pdf.py."""

    def test_build_styles_contains_expected_keys(self) -> None:
        styles = gp.build_styles()
        self.assertEqual(
            set(styles.keys()),
            {"title", "subtitle", "h1", "h2", "body", "cell", "cell_hdr"},
        )

    def test_make_table_handles_multi_single_and_empty_rows(self) -> None:
        styles = gp.build_styles()
        header = [Paragraph("Col1", styles["cell_hdr"]), Paragraph("Col2", styles["cell_hdr"])]
        body = [Paragraph("A", styles["cell"]), Paragraph("B", styles["cell"])]

        multi = gp.make_table([header, body], [50, 50])
        self.assertEqual(multi.repeatRows, 1)

        single = gp.make_table([header], [50, 50])
        self.assertEqual(single.repeatRows, 0)

        with self.assertRaises(ValueError):
            gp.make_table([], [50, 50])

    def test_add_page_number_draws_header_and_footer(self) -> None:
        canvas = mock.MagicMock()
        doc = mock.MagicMock(page=3)
        gp.add_page_number(canvas, doc)
        canvas.saveState.assert_called_once()
        canvas.drawRightString.assert_called_once()
        self.assertIn("Page 3", canvas.drawRightString.call_args.args[2])
        canvas.drawString.assert_called_once()
        canvas.restoreState.assert_called_once()

    def test_sanitize_text_escapes_xml_strips_controls_and_coerces_scalars(self) -> None:
        raw = "<script>alert('xss')</script> & \"quote\" \x00\x07\x1b"
        cleaned = gp.sanitize_text(raw, "test_field")
        self.assertNotIn("<script>", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertNotIn("\x07", cleaned)
        self.assertNotIn("\x1b", cleaned)
        self.assertIn("&lt;script&gt;", cleaned)
        self.assertIn("&amp;", cleaned)
        self.assertIn("&quot;quote&quot;", cleaned)
        self.assertIn("&apos;xss&apos;", cleaned)

        self.assertEqual(gp.sanitize_text(7.5, "cvss"), "7.5")
        self.assertEqual(gp.sanitize_text(None, "nullable"), "N/A")
        with self.assertRaises(ValueError):
            gp.sanitize_text({"nested": "bad"}, "bad_field")

    def test_split_long_text_chunks_unbroken_strings(self) -> None:
        chunks = gp._split_long_text("X" * 3000, chunk_size=1200)
        self.assertEqual(len(chunks), 3)
        self.assertTrue(all(len(c) <= 1200 for c in chunks))
        self.assertEqual("".join(chunks), "X" * 3000)

    def test_validate_report_data_rejects_malformed_schemas(self) -> None:
        with self.assertRaises(ValueError):
            gp.validate_report_data(["not", "a", "dict"])

        bad_meta = _sample_report_data()
        del bad_meta["metadata"]["assessor"]
        with self.assertRaises(ValueError):
            gp.validate_report_data(bad_meta)

        bad_finding = _sample_report_data()
        del bad_finding["findings"][0]["recommendation"]
        with self.assertRaises(ValueError):
            gp.validate_report_data(bad_finding)

        too_many = _sample_report_data()
        too_many["findings"] = [too_many["findings"][0]] * (gp.MAX_ITEMS + 1)
        with self.assertRaises(ValueError):
            gp.validate_report_data(too_many)

    def test_generate_pdf_handles_adversarial_and_edge_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # 1. Numeric CVSS, None fields, XML/HTML injection, control chars, and 10k unbroken string
            adv_data = _sample_report_data()
            adv_data["metadata"]["title"] = "<b>Injected</b>\x00\nTitle"
            adv_data["executive_summary"] = "<img src='http://evil.invalid/x'/> & <para>pwn</para>\x07"
            adv_data["findings"][0]["cvss_score"] = 7.5
            adv_data["findings"][0]["impact"] = None
            adv_data["findings"][0]["description"] = "A" * 10_000
            adv_data["findings"][0]["evidence"] = "<script>alert(1)</script> " + ("B " * 1500)

            in_json = tmp_dir / "adv.json"
            out_pdf = tmp_dir / "adv.pdf"
            in_json.write_text(json.dumps(adv_data), encoding="utf-8")

            result = gp.generate_pdf(in_json, out_pdf)
            self.assertEqual(result, out_pdf.resolve())
            pdf_bytes = out_pdf.read_bytes()
            self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
            self.assertIn(b"%%EOF", pdf_bytes[-64:])

            # 2. Empty findings & empty comparisons
            empty_data = _sample_report_data()
            empty_data["before_after_comparison"] = []
            empty_data["findings"] = []
            empty_json = tmp_dir / "empty.json"
            empty_pdf = tmp_dir / "empty.pdf"
            empty_json.write_text(json.dumps(empty_data), encoding="utf-8")
            gp.generate_pdf(empty_json, empty_pdf)
            self.assertTrue(empty_pdf.read_bytes().startswith(b"%PDF-"))

    def test_path_validation_security_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            valid_json = tmp_dir / "valid.json"
            valid_json.write_text(json.dumps(_sample_report_data()), encoding="utf-8")

            # Missing input
            with self.assertRaises(FileNotFoundError):
                gp.generate_pdf(tmp_dir / "missing.json", tmp_dir / "out.pdf")

            # Non-PDF output suffix
            with self.assertRaises(ValueError):
                gp.generate_pdf(valid_json, tmp_dir / "evil.py")

            # Null byte in path
            with self.assertRaises(ValueError):
                gp.generate_pdf(Path(f"{valid_json}\x00"), tmp_dir / "out.pdf")

            # Oversized JSON rejection
            with mock.patch.object(gp, "MAX_JSON_BYTES", 10):
                with self.assertRaises(ValueError):
                    gp.generate_pdf(valid_json, tmp_dir / "out.pdf")

            # Symlink rejection
            with mock.patch.object(Path, "is_symlink", return_value=True):
                with self.assertRaises(ValueError):
                    gp.generate_pdf(valid_json, tmp_dir / "out.pdf")

    def test_atomic_write_preserves_existing_pdf_on_build_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            in_json = tmp_dir / "in.json"
            out_pdf = tmp_dir / "report.pdf"
            in_json.write_text(json.dumps(_sample_report_data()), encoding="utf-8")
            out_pdf.write_bytes(b"%PDF-ORIGINAL-CONTENT")

            with mock.patch.object(gp.SimpleDocTemplate, "build", side_effect=RuntimeError("boom")):
                with self.assertRaises(RuntimeError):
                    gp.generate_pdf(in_json, out_pdf)

            self.assertEqual(out_pdf.read_bytes(), b"%PDF-ORIGINAL-CONTENT")
            leftover_temps = list(tmp_dir.glob(".vapt_tmp_*"))
            self.assertEqual(leftover_temps, [])

    def test_cli_main_validate_only_and_generate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            nonexistent_out = tmp_dir / "never_created_dir" / "out.pdf"
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = gp.main(["--data", str(FINDINGS_DATA_PATH), "--output", str(nonexistent_out), "--validate-only"])
            self.assertEqual(rc, 0)
            self.assertIn("Validated VAPT findings JSON", out_buf.getvalue())
            self.assertFalse(nonexistent_out.parent.exists())

            out_pdf = tmp_dir / "cli_out.pdf"
            out_buf2, err_buf2 = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf2), contextlib.redirect_stderr(err_buf2):
                rc_gen = gp.main(["--data", str(FINDINGS_DATA_PATH), "--output", str(out_pdf)])
            self.assertEqual(rc_gen, 0)
            self.assertIn("Generated VAPT report PDF", out_buf2.getvalue())
            self.assertTrue(out_pdf.exists())

            out_buf3, err_buf3 = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf3), contextlib.redirect_stderr(err_buf3):
                rc_bad = gp.main(["--data", str(tmp_dir / "missing.json"), "--validate-only"])
            self.assertEqual(rc_bad, 1)
            self.assertIn("Error:", err_buf3.getvalue())


class TestRepositoryIntegrity(unittest.TestCase):
    """Verify repository data consistency, CVSS math, links, and HTML safety."""

    def test_findings_json_and_cvss_scores_are_consistent(self) -> None:
        data = gp.load_report_data(FINDINGS_DATA_PATH)
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")

        for item in data["findings"]:
            fid = item["id"]
            vec = item["cvss_vector"]
            if vec.startswith("CVSS:3.1/"):
                expected = f"{_compute_cvss31_base(vec):.1f}"
                self.assertEqual(item["cvss_score"], expected, f"{fid} CVSS score mismatch")
            self.assertIn(f"`{fid}`", readme)
            self.assertIn(f"`{item['cvss_score']}`", readme)

    def test_all_evidence_paths_exist(self) -> None:
        data = gp.load_report_data(FINDINGS_DATA_PATH)
        for item in data["findings"]:
            for match in re.findall(r"(?:0[1-8]-[A-Za-z-]+/[^\s),;\"']+)", item["evidence"]):
                clean = match.rstrip(".")
                self.assertTrue((REPO_ROOT / clean).exists(), f"Missing evidence path: {clean}")

    def test_all_markdown_relative_links_resolve(self) -> None:
        for md_path in sorted(REPO_ROOT.rglob("*.md")):
            text = md_path.read_text(encoding="utf-8")
            for _, target in re.findall(r"\[([^\]]+)\]\(([^)]+)\)", text):
                if target.startswith(("http://", "https://", "#")):
                    continue
                clean = target.split("#", 1)[0]
                resolved = (md_path.parent / clean).resolve()
                self.assertTrue(resolved.exists(), f"Broken link in {md_path}: {target}")

    def test_phase_finding_ids_match_canonical_ids(self) -> None:
        zap_readme = (REPO_ROOT / "03-ZAP-Scanning" / "README.md").read_text(encoding="utf-8")
        self.assertIn("Vulnerable JS Library", zap_readme)
        self.assertIn("Confirmed (`VAPT-02`)", zap_readme)
        self.assertIn("Confirmed (`VAPT-04`)", zap_readme)
        self.assertIn("Confirmed (`VAPT-05`)", zap_readme)
        self.assertIn("Confirmed (`VAPT-06`)", zap_readme)

        fixes_md = (REPO_ROOT / "06-Remediation" / "security-fixes.md").read_text(encoding="utf-8")
        self.assertIn("CORS & CSP Misconfiguration Fixes (`VAPT-04`, `VAPT-05`, `VAPT-06`)", fixes_md)
        self.assertIn("SQL Injection Remediation (`VAPT-07`)", fixes_md)
        self.assertIn("IDOR & Broken Access Control Remediation (`VAPT-01`, `VAPT-03`)", fixes_md)

    def test_zap_html_report_has_no_scripts_or_leaked_jwts_and_valid_assets(self) -> None:
        zap_dir = REPO_ROOT / "03-ZAP-Scanning"
        html = (zap_dir / "Before-Remediation-Report.html").read_text(encoding="utf-8")
        self.assertEqual(len(re.findall(r"<script\b", html, re.I)), 0)
        self.assertEqual(len(re.findall(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", html)), 0)

        for ref in set(re.findall(r'(?:src|href)="([^"]+)"', html)):
            if ref.startswith(("http://", "https://", "#")):
                continue
            self.assertTrue((zap_dir / ref).exists(), f"Missing ZAP report asset: {ref}")

    def test_no_secrets_private_keys_or_local_user_paths(self) -> None:
        win_user_prefix = "C:" + "\\Users\\"
        wsl_user_prefix = "/mnt/c/" + "Users/"
        secret_patterns = (
            re.compile(r"gh[pousr]_" + r"[A-Za-z0-9_]{20,}"),
            re.compile(r"github_pat_" + r"[A-Za-z0-9_]{20,}"),
            re.compile(r"AKIA" + r"[0-9A-Z]{16}"),
            re.compile(r"BEGIN [A-Z ]*" + r"PRIVATE KEY"),
            re.compile(r"eyJ[A-Za-z0-9_-]{10,}\." + r"[A-Za-z0-9_-]{10,}"),
            re.compile(
                "|".join(
                    (
                        "RAJ" + "NISH",
                        "raj-" + "1501",
                        "rajstudy" + "zone",
                        re.escape(wsl_user_prefix),
                        re.escape(win_user_prefix),
                    )
                ),
                re.I,
            ),
        )
        for p in sorted(REPO_ROOT.rglob("*")):
            if not p.is_file() or ".git" in p.parts or "__pycache__" in p.parts or "_site" in p.parts:
                continue
            if p.suffix.lower() in {".jpg", ".jpeg", ".png", ".pdf"}:
                text = p.read_bytes().decode("latin-1", errors="ignore")
            else:
                text = p.read_text(encoding="utf-8", errors="replace")
            for pat in secret_patterns:
                self.assertIsNone(pat.search(text), f"Sensitive pattern {pat.pattern} found in {p}")


class TestStaticSiteBuild(unittest.TestCase):
    """Verify GitHub Pages static bundle builds cleanly without leaks or broken paths."""

    def test_build_static_site_bundle_is_complete_and_sanitized(self) -> None:
        build_path = REPO_ROOT / "dashboard" / "build_static.py"
        spec = importlib.util.spec_from_file_location("build_static", build_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "site"
            mod.build_static_site(out)

            for required in (
                ".nojekyll",
                "index.html",
                "README.md",
                "static/styles.css",
                "static/app.js",
                "static/overview.json",
                "03-ZAP-Scanning/Before-Remediation-Report.html",
                "08-Final-Report/VAPT-Final-Report.pdf",
                "04-Manual-Testing/evidence/idor-basket-poc.jpg",
            ):
                self.assertTrue((out / required).is_file(), f"Missing static asset: {required}")

            for forbidden in (".git", ".gitignore", "dashboard/server.py", ".github"):
                self.assertFalse((out / forbidden).exists(), f"Forbidden path in static site: {forbidden}")

            index_text = (out / "index.html").read_text(encoding="utf-8")
            self.assertIn('http-equiv="Content-Security-Policy"', index_text)
            self.assertNotIn("unsafe-inline", index_text)
            self.assertNotIn("__CSRF_TOKEN__", index_text)

            overview_text = (out / "static" / "overview.json").read_text(encoding="utf-8")
            overview = json.loads(overview_text)
            self.assertEqual(overview["repo_root"], "Web-Application-VAPT")
            self.assertNotIn("C:" + "\\Users", overview_text)
            self.assertNotIn("RAJ" + "NISH", overview_text)


class TestDashboardServer(unittest.TestCase):
    """Functional and security tests for dashboard/server.py and static frontend."""

    @classmethod
    def setUpClass(cls) -> None:
        dash_path = REPO_ROOT / "dashboard" / "server.py"
        spec = importlib.util.spec_from_file_location("dashboard_server", dash_path)
        assert spec is not None and spec.loader is not None
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.server, cls.csrf_token = cls.mod.create_server(host="127.0.0.1", port=0)
        cls.port = cls.server.server_address[1]
        cls.server.RequestHandlerClass = cls.mod.make_handler_class(cls.port, cls.csrf_token, quiet=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def _request(self, method: str, path: str, *, headers: dict | None = None, body: str | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            req_headers = {"Host": f"127.0.0.1:{self.port}"}
            if headers:
                req_headers.update(headers)
            conn.request(method, path, body=body, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, dict(resp.getheaders()), raw
        finally:
            conn.close()

    def test_dashboard_html_and_strict_csp_headers(self) -> None:
        status, headers, raw = self._request("GET", "/")
        self.assertEqual(status, 200)
        text = raw.decode("utf-8")
        self.assertIn(self.csrf_token, text)
        self.assertNotIn("__CSRF_TOKEN__", text)
        csp = headers.get("Content-Security-Policy", "")
        self.assertIn("script-src 'self'", csp)
        self.assertIn("style-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("X-Frame-Options"), "SAMEORIGIN")

    def test_overview_api_and_static_assets(self) -> None:
        status, _, raw = self._request("GET", "/api/overview")
        self.assertEqual(status, 200)
        payload = json.loads(raw.decode("utf-8"))
        self.assertEqual(len(payload["findings"]), 7)
        self.assertEqual(len(payload["evidence_images"]), 4)
        self.assertTrue(payload["artifacts"]["pdf"]["exists"])
        self.assertTrue(payload["artifacts"]["zap_html"]["exists"])

        for asset in ("/static/styles.css", "/static/app.js"):
            st, _, _ = self._request("GET", asset)
            self.assertEqual(st, 200)

    def test_path_traversal_dotfiles_and_host_spoofing_blocked(self) -> None:
        for bad_path in (
            "/api/file?path=../secret.txt",
            "/api/file?path=%2e%2e/secret.txt",
            "/api/file?path=.gitignore",
            "/.git/HEAD",
            "/.gitignore",
            "/static/../server.py",
        ):
            status, _, _ = self._request("GET", bad_path)
            self.assertEqual(status, 404, f"Expected 404 for {bad_path}")

        status_host, _, _ = self._request("GET", "/", headers={"Host": "evil.example:8765"})
        self.assertEqual(status_host, 403)

    def test_post_action_csrf_origin_and_execution_guards(self) -> None:
        origin = f"http://127.0.0.1:{self.port}"
        body = json.dumps({"action": "validate"})

        # Missing Origin
        st, _, _ = self._request(
            "POST", "/api/action",
            headers={"Content-Type": "application/json", "X-CSRF-Token": self.csrf_token},
            body=body,
        )
        self.assertEqual(st, 403)

        # Cross-origin
        st, _, _ = self._request(
            "POST", "/api/action",
            headers={"Content-Type": "application/json", "Origin": "https://attacker.invalid", "X-CSRF-Token": self.csrf_token},
            body=body,
        )
        self.assertEqual(st, 403)

        # Bad CSRF token
        st, _, _ = self._request(
            "POST", "/api/action",
            headers={"Content-Type": "application/json", "Origin": origin, "X-CSRF-Token": "wrong"},
            body=body,
        )
        self.assertEqual(st, 403)

        # Disallowed action
        st, _, _ = self._request(
            "POST", "/api/action",
            headers={"Content-Type": "application/json", "Origin": origin, "X-CSRF-Token": self.csrf_token},
            body=json.dumps({"action": "shell_exec"}),
        )
        self.assertEqual(st, 400)

        # Valid action
        st, _, raw = self._request(
            "POST", "/api/action",
            headers={"Content-Type": "application/json", "Origin": origin, "X-CSRF-Token": self.csrf_token},
            body=body,
        )
        self.assertEqual(st, 200)
        res = json.loads(raw.decode("utf-8"))
        self.assertTrue(res["ok"])
        self.assertEqual(res["exit_code"], 0)

    def test_frontend_static_xss_and_csp_hygiene(self) -> None:
        index_html = (REPO_ROOT / "dashboard" / "static" / "index.html").read_text(encoding="utf-8")
        app_js = (REPO_ROOT / "dashboard" / "static" / "app.js").read_text(encoding="utf-8")
        self.assertNotRegex(index_html, r"\b(?:style|on[a-z]+)\s*=")
        self.assertNotRegex(app_js, r"\.(?:innerHTML|outerHTML|insertAdjacentHTML)\b")


if __name__ == "__main__":
    unittest.main()
