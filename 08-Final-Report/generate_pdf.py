"""Generate VAPT-Final-Report.pdf from 08-Final-Report/findings-data.json."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR / "findings-data.json"
OUTPUT_PDF = BASE_DIR / "VAPT-Final-Report.pdf"

MAX_JSON_BYTES = 5 * 1024 * 1024  # 5 MiB upper bound against JSON memory DoS
MAX_ITEMS = 500
MAX_FIELD_CHARS = 20_000
MAX_CELL_CHARS = 1_200
MAX_SUMMARY_CELL_CHARS = 1_000

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

REQUIRED_METADATA_KEYS = (
    "title",
    "status",
    "report_date",
    "target_application",
    "target_url",
    "scanner_version",
    "methodology",
    "assessor",
)
REQUIRED_COMPARISON_KEYS = ("control", "before", "after", "status")
REQUIRED_FINDING_KEYS = (
    "id",
    "title",
    "owasp_category",
    "severity",
    "cvss_score",
    "cvss_vector",
    "affected_component",
    "description",
    "impact",
    "evidence",
    "recommendation",
)


def _coerce_scalar(value: Any, field_name: str, max_len: int = MAX_FIELD_CHARS) -> str:
    """Convert scalar JSON values to clean strings while stripping invalid XML control chars."""
    if isinstance(value, (dict, list)):
        raise ValueError(f"Field '{field_name}' must be a scalar value, got {type(value).__name__}.")
    raw = "N/A" if value is None else str(value)
    cleaned = _CONTROL_CHAR_RE.sub("", raw)
    if len(cleaned) > max_len:
        return f"{cleaned[:max_len]} ... [truncated]"
    return cleaned


def sanitize_text(value: Any, field_name: str = "field", max_len: int = MAX_FIELD_CHARS) -> str:
    """Sanitize and XML-escape text before passing to ReportLab Paragraph."""
    cleaned = _coerce_scalar(value, field_name=field_name, max_len=max_len)
    return escape(cleaned, entities={'"': "&quot;", "'": "&apos;"})


def _split_long_text(text: str, chunk_size: int = MAX_CELL_CHARS) -> list[str]:
    """Split oversized cell text so single table rows never exceed an A4 page height."""
    if len(text) <= chunk_size:
        return [text]
    chunks: list[str] = []
    remaining = text
    while remaining:
        if len(remaining) <= chunk_size:
            chunks.append(remaining)
            break
        split_at = remaining.rfind(" ", 0, chunk_size + 1)
        if split_at <= chunk_size // 2:
            split_at = chunk_size
        chunks.append(remaining[:split_at].rstrip())
        remaining = remaining[split_at:].lstrip()
    return chunks or [""]


def _validate_data_path(data_path: Path) -> Path:
    """Validate input JSON path against null bytes, symlinks, missing files, and size DoS."""
    if "\x00" in str(data_path):
        raise ValueError("Input path contains invalid null byte.")
    if data_path.is_symlink():
        raise ValueError(f"Refusing to read JSON from symlink: {data_path}")
    resolved_data = data_path.resolve()
    if not resolved_data.exists():
        raise FileNotFoundError(f"Findings data file not found: {resolved_data}")
    if not resolved_data.is_file():
        raise ValueError(f"Findings data path is not a regular file: {resolved_data}")
    if resolved_data.stat().st_size > MAX_JSON_BYTES:
        raise ValueError(f"Findings data exceeds maximum allowed size ({MAX_JSON_BYTES} bytes).")
    return resolved_data


def _validate_output_path(output_pdf: Path) -> Path:
    """Validate output PDF path against null bytes, symlinks, non-PDF targets, and directories."""
    if "\x00" in str(output_pdf):
        raise ValueError("Output path contains invalid null byte.")
    if output_pdf.suffix.lower() != ".pdf":
        raise ValueError(f"Output path must end with '.pdf': {output_pdf}")
    if output_pdf.is_symlink():
        raise ValueError(f"Refusing to write PDF to symlink: {output_pdf}")
    resolved_output = output_pdf.resolve()
    if resolved_output.exists() and resolved_output.is_dir():
        raise ValueError(f"Output path points to a directory: {resolved_output}")
    resolved_output.parent.mkdir(parents=True, exist_ok=True)
    return resolved_output


def _validate_paths(data_path: Path, output_pdf: Path) -> tuple[Path, Path]:
    """Validate input JSON and output PDF paths."""
    return _validate_data_path(data_path), _validate_output_path(output_pdf)


def _require_keys(obj: dict[str, Any], keys: tuple[str, ...], context: str) -> None:
    """Ensure required keys exist in a JSON mapping."""
    missing = [k for k in keys if k not in obj]
    if missing:
        raise ValueError(f"Missing required keys in {context}: {', '.join(missing)}")


def validate_report_data(data: Any) -> dict[str, Any]:
    """Validate the structure and types of loaded VAPT report JSON data."""
    if not isinstance(data, dict):
        raise ValueError("Report JSON root must be an object.")

    meta = data.get("metadata")
    if not isinstance(meta, dict):
        raise ValueError("Report JSON 'metadata' must be an object.")
    _require_keys(meta, REQUIRED_METADATA_KEYS, "metadata")
    for key in REQUIRED_METADATA_KEYS:
        _coerce_scalar(meta[key], f"metadata.{key}")

    if "executive_summary" not in data:
        raise ValueError("Missing required key: executive_summary")
    _coerce_scalar(data["executive_summary"], "executive_summary")

    comparisons = data.get("before_after_comparison", [])
    if not isinstance(comparisons, list):
        raise ValueError("'before_after_comparison' must be a list.")
    if len(comparisons) > MAX_ITEMS:
        raise ValueError(f"'before_after_comparison' exceeds limit of {MAX_ITEMS} entries.")
    for idx, row in enumerate(comparisons):
        if not isinstance(row, dict):
            raise ValueError(f"Comparison entry #{idx} must be an object.")
        _require_keys(row, REQUIRED_COMPARISON_KEYS, f"before_after_comparison[{idx}]")
        for key in REQUIRED_COMPARISON_KEYS:
            _coerce_scalar(row[key], f"before_after_comparison[{idx}].{key}")

    findings = data.get("findings")
    if not isinstance(findings, list):
        raise ValueError("Report JSON 'findings' must be a list.")
    if len(findings) > MAX_ITEMS:
        raise ValueError(f"'findings' exceeds limit of {MAX_ITEMS} entries.")
    for idx, item in enumerate(findings):
        if not isinstance(item, dict):
            raise ValueError(f"Finding entry #{idx} must be an object.")
        _require_keys(item, REQUIRED_FINDING_KEYS, f"findings[{idx}]")
        for key in REQUIRED_FINDING_KEYS:
            _coerce_scalar(item[key], f"findings[{idx}].{key}")

    return data


def load_report_data(data_path: Path) -> dict[str, Any]:
    """Read and validate JSON report data from disk."""
    try:
        raw = data_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Unable to read JSON file '{data_path}': {exc}") from exc

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in '{data_path}': {exc}") from exc

    return validate_report_data(parsed)


def build_styles() -> dict[str, ParagraphStyle]:
    """Create clean report styles for headings, body text, and table cells."""
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "ReportTitle",
            parent=base["Title"],
            fontSize=19,
            leading=23,
            textColor=colors.HexColor("#0F172A"),
            spaceAfter=6,
        ),
        "subtitle": ParagraphStyle(
            "ReportSubtitle",
            parent=base["Normal"],
            fontSize=9.5,
            leading=13.5,
            textColor=colors.HexColor("#475569"),
            spaceAfter=12,
        ),
        "h1": ParagraphStyle(
            "SectionH1",
            parent=base["Heading1"],
            fontSize=13,
            leading=17,
            textColor=colors.HexColor("#1E3A8A"),
            spaceBefore=12,
            spaceAfter=6,
        ),
        "h2": ParagraphStyle(
            "FindingH2",
            parent=base["Heading2"],
            fontSize=10.5,
            leading=14,
            textColor=colors.HexColor("#0F172A"),
            spaceBefore=10,
            spaceAfter=4,
        ),
        "body": ParagraphStyle(
            "BodyText",
            parent=base["Normal"],
            fontSize=9.5,
            leading=13.5,
            textColor=colors.HexColor("#1E293B"),
            spaceAfter=5,
        ),
        "cell": ParagraphStyle(
            "TableCell",
            parent=base["Normal"],
            fontSize=8.5,
            leading=11.5,
            textColor=colors.HexColor("#1E293B"),
        ),
        "cell_hdr": ParagraphStyle(
            "TableHeader",
            parent=base["Normal"],
            fontSize=8.5,
            leading=11.5,
            fontName="Helvetica-Bold",
            textColor=colors.white,
        ),
    }


def make_table(rows: list[list[Paragraph]], col_widths: list[float]) -> Table:
    """Build a consistently styled ReportLab table."""
    if not rows:
        raise ValueError("Table requires at least one row.")
    repeat_rows = 1 if len(rows) > 1 else 0
    tbl = Table(rows, colWidths=col_widths, repeatRows=repeat_rows)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E3A8A")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
            ]
        )
    )
    return tbl


def add_page_number(canvas: Any, doc: Any) -> None:
    """Render subtle footer page numbers on every page."""
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#64748B"))
    canvas.drawRightString(A4[0] - 18 * mm, 12 * mm, f"Page {doc.page}")
    canvas.drawString(18 * mm, 12 * mm, "Web Application VAPT – Before & After Security Assessment")
    canvas.restoreState()


def _build_finding_detail_rows(item: dict[str, Any], styles: dict[str, ParagraphStyle]) -> list[list[Paragraph]]:
    """Build detailed finding table rows, splitting long text across rows safely."""
    rows: list[list[Paragraph]] = [
        [Paragraph("Attribute", styles["cell_hdr"]), Paragraph("Details", styles["cell_hdr"])],
        [
            Paragraph("Severity / CVSS", styles["cell"]),
            Paragraph(
                f"{sanitize_text(item['severity'], 'severity', MAX_CELL_CHARS)} | "
                f"Score: {sanitize_text(item['cvss_score'], 'cvss_score', 64)} "
                f"({sanitize_text(item['cvss_vector'], 'cvss_vector', 128)})",
                styles["cell"],
            ),
        ],
        [
            Paragraph("OWASP Mapping", styles["cell"]),
            Paragraph(sanitize_text(item["owasp_category"], "owasp_category", MAX_CELL_CHARS), styles["cell"]),
        ],
        [
            Paragraph("Affected Component", styles["cell"]),
            Paragraph(sanitize_text(item["affected_component"], "affected_component", MAX_CELL_CHARS), styles["cell"]),
        ],
    ]

    long_fields = (
        ("Description", "description"),
        ("Impact", "impact"),
        ("Evidence", "evidence"),
        ("Recommendation", "recommendation"),
    )
    for label, key in long_fields:
        raw_text = _coerce_scalar(item[key], key)
        for chunk_idx, chunk in enumerate(_split_long_text(raw_text, MAX_CELL_CHARS)):
            row_label = label if chunk_idx == 0 else f"{label} (cont.)"
            rows.append(
                [
                    Paragraph(row_label, styles["cell"]),
                    Paragraph(escape(chunk, entities={'"': "&quot;", "'": "&apos;"}), styles["cell"]),
                ]
            )
    return rows


def generate_pdf(data_path: Path = DATA_PATH, output_pdf: Path = OUTPUT_PDF) -> Path:
    """Read validated findings JSON and atomically write a formatted PDF VAPT report."""
    resolved_data, resolved_output = _validate_paths(Path(data_path), Path(output_pdf))
    data = load_report_data(resolved_data)
    meta = data["metadata"]
    findings = data["findings"]
    comparisons = data.get("before_after_comparison", [])
    styles = build_styles()

    clean_pdf_title = _coerce_scalar(meta["title"], "metadata.title", max_len=200).replace("\r", " ").replace("\n", " ")

    story: list[Any] = [
        Paragraph(sanitize_text(meta["title"], "metadata.title", MAX_SUMMARY_CELL_CHARS), styles["title"]),
        Paragraph(
            f"<b>Status:</b> {sanitize_text(meta['status'], 'metadata.status', MAX_SUMMARY_CELL_CHARS)} | "
            f"<b>Date:</b> {sanitize_text(meta['report_date'], 'metadata.report_date', 64)}",
            styles["subtitle"],
        ),
    ]

    meta_rows = [
        [Paragraph("Engagement Field", styles["cell_hdr"]), Paragraph("Details", styles["cell_hdr"])],
        [Paragraph("Target Application", styles["cell"]), Paragraph(sanitize_text(meta["target_application"], "metadata.target_application", MAX_SUMMARY_CELL_CHARS), styles["cell"])],
        [Paragraph("Target URL", styles["cell"]), Paragraph(sanitize_text(meta["target_url"], "metadata.target_url", MAX_SUMMARY_CELL_CHARS), styles["cell"])],
        [Paragraph("Scanners", styles["cell"]), Paragraph(sanitize_text(meta["scanner_version"], "metadata.scanner_version", MAX_SUMMARY_CELL_CHARS), styles["cell"])],
        [Paragraph("Methodology", styles["cell"]), Paragraph(sanitize_text(meta["methodology"], "metadata.methodology", MAX_SUMMARY_CELL_CHARS), styles["cell"])],
        [Paragraph("Assessor", styles["cell"]), Paragraph(sanitize_text(meta["assessor"], "metadata.assessor", MAX_SUMMARY_CELL_CHARS), styles["cell"])],
    ]
    story.append(make_table(meta_rows, [45 * mm, 129 * mm]))
    story.append(Spacer(1, 8))

    story.append(Paragraph("1. Executive Summary", styles["h1"]))
    story.append(Paragraph(sanitize_text(data["executive_summary"], "executive_summary"), styles["body"]))

    story.append(Paragraph("2. Before vs. After Remediation Comparison", styles["h1"]))
    comp_rows = [
        [
            Paragraph("Security Control / Area", styles["cell_hdr"]),
            Paragraph("Before Remediation", styles["cell_hdr"]),
            Paragraph("After Remediation", styles["cell_hdr"]),
            Paragraph("Status", styles["cell_hdr"]),
        ]
    ]
    if comparisons:
        for row in comparisons:
            comp_rows.append(
                [
                    Paragraph(sanitize_text(row["control"], "control", MAX_SUMMARY_CELL_CHARS), styles["cell"]),
                    Paragraph(sanitize_text(row["before"], "before", MAX_SUMMARY_CELL_CHARS), styles["cell"]),
                    Paragraph(sanitize_text(row["after"], "after", MAX_SUMMARY_CELL_CHARS), styles["cell"]),
                    Paragraph(sanitize_text(row["status"], "status", 128), styles["cell"]),
                ]
            )
    else:
        comp_rows.append(
            [
                Paragraph("No comparison entries recorded.", styles["cell"]),
                Paragraph("-", styles["cell"]),
                Paragraph("-", styles["cell"]),
                Paragraph("N/A", styles["cell"]),
            ]
        )
    story.append(make_table(comp_rows, [46 * mm, 54 * mm, 52 * mm, 22 * mm]))

    story.append(Paragraph("3. Summary of Findings", styles["h1"]))
    summary_rows = [
        [
            Paragraph("ID", styles["cell_hdr"]),
            Paragraph("Finding Title", styles["cell_hdr"]),
            Paragraph("OWASP Top 10", styles["cell_hdr"]),
            Paragraph("Severity", styles["cell_hdr"]),
            Paragraph("CVSS", styles["cell_hdr"]),
        ]
    ]
    if findings:
        for item in findings:
            summary_rows.append(
                [
                    Paragraph(sanitize_text(item["id"], "id", 64), styles["cell"]),
                    Paragraph(sanitize_text(item["title"], "title", MAX_SUMMARY_CELL_CHARS), styles["cell"]),
                    Paragraph(sanitize_text(item["owasp_category"], "owasp_category", MAX_SUMMARY_CELL_CHARS), styles["cell"]),
                    Paragraph(sanitize_text(item["severity"], "severity", 256), styles["cell"]),
                    Paragraph(sanitize_text(item["cvss_score"], "cvss_score", 32), styles["cell"]),
                ]
            )
    else:
        summary_rows.append(
            [
                Paragraph("-", styles["cell"]),
                Paragraph("No findings recorded.", styles["cell"]),
                Paragraph("-", styles["cell"]),
                Paragraph("N/A", styles["cell"]),
                Paragraph("0.0", styles["cell"]),
            ]
        )
    story.append(make_table(summary_rows, [18 * mm, 56 * mm, 44 * mm, 38 * mm, 18 * mm]))

    story.append(PageBreak())
    story.append(Paragraph("4. Detailed Technical Findings & Assessment Checklist", styles["h1"]))

    if not findings:
        story.append(Paragraph("No detailed technical findings were supplied in the assessment data.", styles["body"]))
    else:
        for item in findings:
            story.append(
                Paragraph(
                    f"{sanitize_text(item['id'], 'id', 64)}: {sanitize_text(item['title'], 'title', MAX_SUMMARY_CELL_CHARS)}",
                    styles["h2"],
                )
            )
            story.append(make_table(_build_finding_detail_rows(item, styles), [38 * mm, 136 * mm]))
            story.append(Spacer(1, 8))

    # Write into a sibling temp file first so failed builds never corrupt an existing PDF.
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".vapt_tmp_", suffix=".pdf", dir=resolved_output.parent)
    os.close(tmp_fd)
    tmp_path = Path(tmp_name)
    try:
        doc = SimpleDocTemplate(
            str(tmp_path),
            pagesize=A4,
            leftMargin=18 * mm,
            rightMargin=18 * mm,
            topMargin=18 * mm,
            bottomMargin=20 * mm,
            title=clean_pdf_title,
        )
        doc.build(story, onFirstPage=add_page_number, onLaterPages=add_page_number)
        os.replace(tmp_path, resolved_output)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    return resolved_output


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for validating findings JSON and building VAPT-Final-Report.pdf."""
    parser = argparse.ArgumentParser(description="Generate hardened VAPT PDF report from structured JSON.")
    parser.add_argument("--data", type=Path, default=DATA_PATH, help="Path to findings JSON input file.")
    parser.add_argument("--output", type=Path, default=OUTPUT_PDF, help="Path to output PDF report.")
    parser.add_argument("--validate-only", action="store_true", help="Validate JSON schema without generating PDF.")
    args = parser.parse_args(argv)

    try:
        if args.validate_only:
            resolved_data = _validate_data_path(args.data)
            load_report_data(resolved_data)
            print(f"Validated VAPT findings JSON: {resolved_data}")
        else:
            generated = generate_pdf(args.data, args.output)
            print(f"Generated VAPT report PDF: {generated}")
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
