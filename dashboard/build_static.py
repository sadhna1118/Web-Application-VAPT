"""Build a hardened, secret-free static bundle for 24/7 GitHub Pages deployment."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

DASHBOARD_DIR = Path(__file__).resolve().parent
REPO_ROOT = DASHBOARD_DIR.parent
if str(DASHBOARD_DIR) not in sys.path:
    sys.path.insert(0, str(DASHBOARD_DIR))

import server as srv  # noqa: E402

SAFE_PUBLIC_DIRS = (
    "01-Scope",
    "02-Reconnaissance",
    "03-ZAP-Scanning",
    "04-Manual-Testing",
    "05-Burp-Suite",
    "06-Remediation",
    "07-Rescanning",
    "08-Final-Report",
    "tests",
)
SAFE_PUBLIC_FILES = ("README.md",)

META_CSP = (
    '<meta http-equiv="Content-Security-Policy" '
    'content="default-src \'self\'; script-src \'self\'; style-src \'self\'; '
    'img-src \'self\' data:; object-src \'self\' blob:; frame-src \'self\' blob:; '
    'connect-src \'self\'; form-action \'self\'; base-uri \'self\'">'
)


def _ignore_unsafe(_dir: str, names: list[str]) -> set[str]:
    """Skip dotfiles, caches, and compiled Python bytecode during copytree."""
    return {
        name
        for name in names
        if name.startswith(".") or name == "__pycache__" or name.endswith((".pyc", ".pyo"))
    }


def build_static_site(output_dir: Path) -> Path:
    """Assemble static HTML/CSS/JS, overview.json, and public VAPT artifacts into output_dir."""
    out = output_dir.resolve()
    if out == REPO_ROOT or out == DASHBOARD_DIR:
        raise ValueError(f"Refusing to overwrite source directory: {out}")

    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True, exist_ok=True)

    # Bypass Jekyll processing so all directories and assets resolve cleanly.
    (out / ".nojekyll").write_text("", encoding="utf-8")

    # Copy safe top-level markdown & phase folders only (never .git, .github, or server.py).
    for rel_file in SAFE_PUBLIC_FILES:
        src = REPO_ROOT / rel_file
        if src.is_file() and not src.is_symlink():
            shutil.copy2(src, out / rel_file)

    for rel_dir in SAFE_PUBLIC_DIRS:
        src_dir = REPO_ROOT / rel_dir
        if src_dir.is_dir() and not src_dir.is_symlink():
            shutil.copytree(src_dir, out / rel_dir, ignore=_ignore_unsafe, symlinks=False)

    # Build static frontend directory.
    static_out = out / "static"
    static_out.mkdir(parents=True, exist_ok=True)
    for asset in ("styles.css", "app.js"):
        shutil.copy2(DASHBOARD_DIR / "static" / asset, static_out / asset)

    # Render overview.json with sanitized public posture metadata (zero local OS paths).
    overview = srv.build_overview_payload()
    overview["repo_root"] = REPO_ROOT.name
    overview["security_posture"] = {
        "bind_host": "GitHub Pages (HTTPS)",
        "csp": "Strict meta CSP (script-src 'self'; style-src 'self')",
        "csrf_protection": "Read-only static deployment (no server mutations)",
        "xss_protection": "Zero inline scripts + textContent DOM rendering",
    }
    (static_out / "overview.json").write_text(
        json.dumps(overview, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    # Inject strict meta CSP and replace server CSRF token placeholder in index.html.
    raw_html = (DASHBOARD_DIR / "static" / "index.html").read_text(encoding="utf-8")
    rendered_html = raw_html.replace("__CSRF_TOKEN__", "static-readonly").replace(
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f'<meta name="viewport" content="width=device-width, initial-scale=1">\n  {META_CSP}',
        1,
    )
    (out / "index.html").write_text(rendered_html, encoding="utf-8")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build static GitHub Pages bundle for VAPT Command Deck.")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "_site", help="Output directory for static site.")
    args = parser.parse_args(argv)
    built = build_static_site(args.out)
    print(f"Built static GitHub Pages bundle: {built}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
