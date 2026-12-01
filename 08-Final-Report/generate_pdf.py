"""Generate VAPT-Final-Report.pdf from 08-Final-Report/findings-data.json."""

from __future__ import annotations

import json
from pathlib import Path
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
    tbl = Table(rows, colWidths=col_widths, repeatRows=1)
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


def add_page_number(canvas, doc) -> None:
    """Render subtle footer page numbers on every page."""
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#64748B"))
    canvas.drawRightString(A4[0] - 18 * mm, 12 * mm, f"Page {doc.page}")
    canvas.drawString(18 * mm, 12 * mm, "Web Application VAPT – Before & After Security Assessment")
    canvas.restoreState()


def generate_pdf(data_path: Path = DATA_PATH, output_pdf: Path = OUTPUT_PDF) -> Path:
    """Read structured findings JSON and write a formatted PDF VAPT report."""
    data = json.loads(data_path.read_text(encoding="utf-8"))
    meta = data["metadata"]
    findings = data["findings"]
    comparisons = data.get("before_after_comparison", [])
    styles = build_styles()

    doc = SimpleDocTemplate(
        str(output_pdf),
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=20 * mm,
        title=meta["title"],
    )

    story = [
        Paragraph(escape(meta["title"]), styles["title"]),
        Paragraph(
            f"<b>Status:</b> {escape(meta['status'])} | <b>Date:</b> {escape(meta['report_date'])}",
            styles["subtitle"],
        ),
    ]

    meta_rows = [
        [Paragraph("Engagement Field", styles["cell_hdr"]), Paragraph("Details", styles["cell_hdr"])],
        [Paragraph("Target Application", styles["cell"]), Paragraph(escape(meta["target_application"]), styles["cell"])],
        [Paragraph("Target URL", styles["cell"]), Paragraph(escape(meta["target_url"]), styles["cell"])],
        [Paragraph("Scanners", styles["cell"]), Paragraph(escape(meta["scanner_version"]), styles["cell"])],
        [Paragraph("Methodology", styles["cell"]), Paragraph(escape(meta["methodology"]), styles["cell"])],
        [Paragraph("Assessor", styles["cell"]), Paragraph(escape(meta["assessor"]), styles["cell"])],
    ]
    story.append(make_table(meta_rows, [45 * mm, 129 * mm]))
    story.append(Spacer(1, 8))

    story.append(Paragraph("1. Executive Summary", styles["h1"]))
    story.append(Paragraph(escape(data["executive_summary"]), styles["body"]))

    story.append(Paragraph("2. Before vs. After Remediation Comparison", styles["h1"]))
    comp_rows = [
        [
            Paragraph("Security Control / Area", styles["cell_hdr"]),
            Paragraph("Before Remediation", styles["cell_hdr"]),
            Paragraph("After Remediation", styles["cell_hdr"]),
            Paragraph("Status", styles["cell_hdr"]),
        ]
    ]
    for row in comparisons:
        comp_rows.append(
            [
                Paragraph(escape(row["control"]), styles["cell"]),
                Paragraph(escape(row["before"]), styles["cell"]),
                Paragraph(escape(row["after"]), styles["cell"]),
                Paragraph(escape(row["status"]), styles["cell"]),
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
    for item in findings:
        summary_rows.append(
            [
                Paragraph(escape(item["id"]), styles["cell"]),
                Paragraph(escape(item["title"]), styles["cell"]),
                Paragraph(escape(item["owasp_category"]), styles["cell"]),
                Paragraph(escape(item["severity"]), styles["cell"]),
                Paragraph(escape(item["cvss_score"]), styles["cell"]),
            ]
        )
    story.append(make_table(summary_rows, [18 * mm, 56 * mm, 44 * mm, 38 * mm, 18 * mm]))

    story.append(PageBreak())
    story.append(Paragraph("4. Detailed Technical Findings & Assessment Checklist", styles["h1"]))

    for item in findings:
        story.append(Paragraph(f"{escape(item['id'])}: {escape(item['title'])}", styles["h2"]))
        detail_rows = [
            [Paragraph("Attribute", styles["cell_hdr"]), Paragraph("Details", styles["cell_hdr"])],
            [Paragraph("Severity / CVSS", styles["cell"]), Paragraph(f"{escape(item['severity'])} | Score: {escape(item['cvss_score'])} ({escape(item['cvss_vector'])})", styles["cell"])],
            [Paragraph("OWASP Mapping", styles["cell"]), Paragraph(escape(item["owasp_category"]), styles["cell"])],
            [Paragraph("Affected Component", styles["cell"]), Paragraph(escape(item["affected_component"]), styles["cell"])],
            [Paragraph("Description", styles["cell"]), Paragraph(escape(item["description"]), styles["cell"])],
            [Paragraph("Impact", styles["cell"]), Paragraph(escape(item["impact"]), styles["cell"])],
            [Paragraph("Evidence", styles["cell"]), Paragraph(escape(item["evidence"]), styles["cell"])],
            [Paragraph("Recommendation", styles["cell"]), Paragraph(escape(item["recommendation"]), styles["cell"])],
        ]
        story.append(make_table(detail_rows, [38 * mm, 136 * mm]))
        story.append(Spacer(1, 8))

    doc.build(story, onFirstPage=add_page_number, onLaterPages=add_page_number)
    return output_pdf


if __name__ == "__main__":
    generated = generate_pdf()
    print(f"Generated VAPT report PDF: {generated}")
