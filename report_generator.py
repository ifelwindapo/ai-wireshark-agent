
import re
from pathlib import Path
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
)


# ==========================================
# 1. REPORT CONFIGURATION
# ==========================================

REPORT_DIRECTORY = Path("reports")


# ==========================================
# 2. MARKDOWN REPORT GENERATION
# ==========================================

def generate_markdown(report_text, capture_path, timestamp):

    REPORT_DIRECTORY.mkdir(exist_ok=True)

    capture_name = Path(capture_path).name

    markdown_content = f"""
# AI Wireshark Agent - Investigation Report

**Capture file:** {capture_name}

**Generated:** {timestamp}

---

{report_text}
"""

    filename = f"investigation_{timestamp.replace(':', '-').replace(' ', '_')}.md"

    report_path = REPORT_DIRECTORY / filename

    report_path.write_text(
        markdown_content.strip(),
        encoding="utf-8"
    )

    return report_path


# ==========================================
# 3. PDF REPORT GENERATION
# ==========================================

def generate_pdf(report_text, capture_path, timestamp):

    REPORT_DIRECTORY.mkdir(exist_ok=True)

    capture_name = Path(capture_path).name

    filename = f"investigation_{timestamp.replace(':', '-').replace(' ', '_')}.pdf"

    report_path = REPORT_DIRECTORY / filename

    document = SimpleDocTemplate(
        str(report_path),
        pagesize=letter,
        rightMargin=0.7 * inch,
        leftMargin=0.7 * inch,
        topMargin=0.7 * inch,
        bottomMargin=0.7 * inch
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=20,
        alignment=TA_CENTER,
        spaceAfter=18
    )

    heading_style = ParagraphStyle(
        "ReportHeading",
        parent=styles["Heading2"],
        fontSize=13,
        spaceBefore=12,
        spaceAfter=7
    )

    body_style = ParagraphStyle(
        "ReportBody",
        parent=styles["BodyText"],
        fontSize=9,
        leading=14,
        spaceAfter=6
    )

    story = []

    # Report title
    story.append(
        Paragraph("AI Wireshark Agent", title_style)
    )

    story.append(
        Paragraph("Investigation Report", heading_style)
    )

    story.append(
        Paragraph(
            f"<b>Capture file:</b> {escape(capture_name)}",
            body_style
        )
    )

    story.append(
        Paragraph(
            f"<b>Generated:</b> {escape(timestamp)}",
            body_style
        )
    )

    story.append(Spacer(1, 15))

    # Convert report text into PDF paragraphs.
    for line in report_text.splitlines():

        line = line.strip()

        if not line:
            story.append(Spacer(1, 5))
            continue

        # Remove Markdown heading symbols.
        if line.startswith("#"):
            heading = line.lstrip("#").strip()

            story.append(
                Paragraph(escape(heading), heading_style)
            )

        # Format bullet points.
        elif line.startswith("- ") or line.startswith("* "):
            bullet_text = escape(line[2:])

            story.append(
                Paragraph(
                    f"&bull; {bullet_text}",
                    body_style
                )
            )

        # Format numbered list items.
        elif re.match(r"^\d+\.\s", line):
            story.append(
                Paragraph(escape(line), body_style)
            )

        else:
            story.append(
                Paragraph(escape(line), body_style)
            )

    document.build(story)

    return report_path


# ==========================================
# 4. GENERATE BOTH REPORT FORMATS
# ==========================================

def generate_reports(report_text, capture_path):

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    markdown_path = generate_markdown(
        report_text,
        capture_path,
        timestamp
    )

    pdf_path = generate_pdf(
        report_text,
        capture_path,
        timestamp
    )

    return {
        "markdown": markdown_path,
        "pdf": pdf_path
    }