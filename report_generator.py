
import re
from pathlib import Path
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    HRFlowable,
    Table,
    TableStyle,
)


# ==========================================
# 1. REPORT CONFIGURATION
# ==========================================

REPORT_DIRECTORY = Path("reports")

NAVY = colors.HexColor("#183153")
BLUE = colors.HexColor("#2878B5")
LIGHT_GREY = colors.HexColor("#EEF2F6")
DARK_GREY = colors.HexColor("#4B5563")

TOOL_LABELS = {
    "analyze_dns": "DNS analysis",
    "analyze_retransmissions": "TCP retransmission analysis",
    "analyze_handshakes": "TCP handshake analysis",
    "analyze_conversations": "Network conversation analysis",
    "analyze_protocols": "Protocol distribution analysis",
    "analyze_ip_activity": "IP address analysis",
}


# ==========================================
# 2. FILE NAMING
# ==========================================

def create_filename(timestamp, extension):

    safe_timestamp = (
        timestamp.replace(":", "-").replace(" ", "_")
    )

    return f"investigation_{safe_timestamp}.{extension}"


# ==========================================
# 3. EXTRACT STRUCTURED RESULTS
# ==========================================

def get_successful_data(analysis_results, tool_name):

    result = analysis_results.get(tool_name)

    if not isinstance(result, dict):
        return None

    if result.get("status") != "success":
        return None

    data = result.get("data")

    return data if isinstance(data, dict) or isinstance(data, list) else None


# ==========================================
# 4. BUILD MARKDOWN TABLES
# ==========================================

def build_markdown_tables(analysis_results):

    sections = ["## Structured Analysis Data"]

    # --------------------------------------
    # Tool execution status
    # --------------------------------------

    sections.append("### Analysis Tool Status")
    sections.append("| Analysis | Status |")
    sections.append("|---|---|")

    for tool_name, label in TOOL_LABELS.items():

        result = analysis_results.get(tool_name)

        if not isinstance(result, dict):
            status = "Not run"
        elif result.get("status") == "success":
            status = "Successful"
        else:
            status = "Failed"

        sections.append(f"| {label} | {status} |")

    # --------------------------------------
    # Protocol distribution
    # --------------------------------------

    protocols = get_successful_data(
        analysis_results,
        "analyze_protocols"
    )

    if protocols is not None:

        sections.append("### Protocol Distribution")
        sections.append("| Protocol | Packets | Percentage |")
        sections.append("|---|---:|---:|")

        counts = protocols.get("protocol_counts", {})
        percentages = protocols.get("protocol_percentages", {})

        for protocol, count in counts.items():

            percentage = percentages.get(protocol, "N/A")

            sections.append(
                f"| {protocol.upper()} | {count} | {percentage}% |"
            )

        sections.append(
            f"\nTotal packets: **{protocols.get('total_packets', 0)}**"
        )

    # --------------------------------------
    # IP address activity
    # --------------------------------------

    ip_data = get_successful_data(
        analysis_results,
        "analyze_ip_activity"
    )

    if ip_data is not None:

        sections.append("### IP Address Activity")
        sections.append(
            "| IP Address | Packets Sent | Packets Received | Total Appearances |"
        )
        sections.append("|---|---:|---:|---:|")

        for address, stats in ip_data.get("ip_activity", {}).items():

            sections.append(
                f"| {address} "
                f"| {stats.get('packets_sent', 0)} "
                f"| {stats.get('packets_received', 0)} "
                f"| {stats.get('total_packets', 0)} |"
            )

        sections.append(
            f"\nUnique IP addresses: **{ip_data.get('unique_ip_addresses', 0)}**"
        )

    # --------------------------------------
    # Network conversations
    # --------------------------------------

    conversations = get_successful_data(
        analysis_results,
        "analyze_conversations"
    )

    if conversations is not None:

        sections.append("### Network Conversations")
        sections.append(
            "| Protocol | Endpoint 1 | Endpoint 2 | Packets | Bytes |"
        )
        sections.append("|---|---|---|---:|---:|")

        for conversation in conversations:

            endpoints = conversation.get("endpoints", [])

            endpoint_1 = endpoints[0] if len(endpoints) > 0 else "N/A"
            endpoint_2 = endpoints[1] if len(endpoints) > 1 else "N/A"

            sections.append(
                f"| {conversation.get('protocol', 'N/A')} "
                f"| {endpoint_1} "
                f"| {endpoint_2} "
                f"| {conversation.get('packets', 0)} "
                f"| {conversation.get('bytes', 0)} |"
            )

        if not conversations:
            sections.append("| No conversations found | | | 0 | 0 |")

    # --------------------------------------
    # TCP retransmissions
    # --------------------------------------

    retransmissions = get_successful_data(
        analysis_results,
        "analyze_retransmissions"
    )

    if retransmissions is not None:

        sections.append("### TCP Retransmissions")
        sections.append(
            f"Detected retransmissions: **{retransmissions.get('retransmission_count', 0)}**"
        )

    # --------------------------------------
    # TCP handshake activity
    # --------------------------------------

    handshakes = get_successful_data(
        analysis_results,
        "analyze_handshakes"
    )

    if handshakes is not None:

        sections.append("### TCP Handshake Activity")
        sections.append("| Measurement | Count |")
        sections.append("|---|---:|")
        sections.append(
            f"| SYN requests | {handshakes.get('syn_requests', 0)} |"
        )
        sections.append(
            f"| SYN-ACK responses | {handshakes.get('syn_ack_responses', 0)} |"
        )
        sections.append(
            f"| Completed handshakes | {handshakes.get('completed_handshakes', 0)} |"
        )
        sections.append(
            f"| Incomplete handshakes | {handshakes.get('incomplete_handshakes', 0)} |"
        )
        sections.append(
            f"| Unanswered SYN requests | {handshakes.get('unanswered_syn_requests', 0)} |"
        )

        attempts = handshakes.get("handshake_attempts", [])

        if attempts:
            sections.append("")
            sections.append("#### Individual Handshake Attempts")
            sections.append(
                "| TCP Stream | Client | Server | SYN Frame | SYN-ACK Frame | Final ACK Frame | Status |"
            )
            sections.append(
                "|---:|---|---|---:|---:|---:|---|"
            )

            for attempt in attempts:
                stream = attempt.get("tcp_stream", attempt.get("stream", "N/A"))
                client = attempt.get("client", "N/A")
                server = attempt.get("server", "N/A")
                syn_frame = attempt.get("syn_frame", "N/A")
                syn_ack_frame = attempt.get("syn_ack_frame", "N/A")
                final_ack_frame = attempt.get("final_ack_frame", "N/A")
                status = attempt.get("status", attempt.get("classification", "N/A"))

                sections.append(
                    f"| {stream} | {client} | {server} | {syn_frame} "
                    f"| {syn_ack_frame} | {final_ack_frame} | {status} |"
                )

    # --------------------------------------
    # DNS activity
    # --------------------------------------

    dns = get_successful_data(
        analysis_results,
        "analyze_dns"
    )

    if dns is not None:

        sections.append("### DNS Activity")
        sections.append("| Measurement | Count |")
        sections.append("|---|---:|")
        sections.append(
            f"| DNS packets | {dns.get('dns_packets', 0)} |"
        )
        sections.append(
            f"| Queries | {dns.get('queries', 0)} |"
        )
        sections.append(
            f"| Responses | {dns.get('responses', 0)} |"
        )

        sections.append("| Queried domain | Query count |")
        sections.append("|---|---:|")

        for domain, count in dns.get("domains", {}).items():
            sections.append(f"| {domain} | {count} |")

    return "\n".join(sections)


# ==========================================
# 5. MARKDOWN REPORT GENERATION
# ==========================================

def generate_markdown(report_text, capture_path, timestamp, analysis_results):

    REPORT_DIRECTORY.mkdir(exist_ok=True)

    capture_name = Path(capture_path).name

    structured_tables = build_markdown_tables(analysis_results)

    markdown_content = f"""# AI Wireshark Agent

## Investigation Report

**Capture file:** {capture_name}

**Generated:** {timestamp}

---

{report_text}

---

{structured_tables}
"""

    report_path = (
        REPORT_DIRECTORY /
        create_filename(timestamp, "md")
    )

    report_path.write_text(
        markdown_content.strip(),
        encoding="utf-8"
    )

    return report_path


# ==========================================
# 6. BUILD PDF TABLES
# ==========================================

def make_pdf_table(headers, rows, widths):

    table_data = [headers] + rows

    table = Table(
        table_data,
        colWidths=widths,
        repeatRows=1,
        hAlign="LEFT"
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("LEADING", (0, 0), (-1, -1), 11),
        ("BACKGROUND", (0, 1), (-1, -1), colors.white),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
            colors.white,
            LIGHT_GREY
        ]),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D1D5DB")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))

    return table


# ==========================================
# 7. PDF HEADER AND FOOTER
# ==========================================

def add_page_details(canvas, document):

    canvas.saveState()

    page_width, page_height = letter

    canvas.setFillColor(NAVY)
    canvas.rect(
        0,
        page_height - 0.48 * inch,
        page_width,
        0.48 * inch,
        fill=1,
        stroke=0
    )

    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 9)

    canvas.drawString(
        0.7 * inch,
        page_height - 0.30 * inch,
        "AI WIRESHARK AGENT"
    )

    canvas.setStrokeColor(LIGHT_GREY)
    canvas.line(
        0.7 * inch,
        0.55 * inch,
        page_width - 0.7 * inch,
        0.55 * inch
    )

    canvas.setFillColor(DARK_GREY)
    canvas.setFont("Helvetica", 8)

    canvas.drawString(
        0.7 * inch,
        0.35 * inch,
        "Network Investigation Report"
    )

    canvas.drawRightString(
        page_width - 0.7 * inch,
        0.35 * inch,
        f"Page {document.page}"
    )

    canvas.restoreState()


# ==========================================
# 8. PDF REPORT GENERATION
# ==========================================

def generate_pdf(report_text, capture_path, timestamp, analysis_results):

    REPORT_DIRECTORY.mkdir(exist_ok=True)

    capture_name = Path(capture_path).name

    report_path = (
        REPORT_DIRECTORY /
        create_filename(timestamp, "pdf")
    )

    document = SimpleDocTemplate(
        str(report_path),
        pagesize=letter,
        rightMargin=0.7 * inch,
        leftMargin=0.7 * inch,
        topMargin=0.75 * inch,
        bottomMargin=0.8 * inch,
        title="AI Wireshark Agent Investigation Report",
        author="AI Wireshark Agent"
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=23,
        leading=28,
        textColor=NAVY,
        alignment=TA_LEFT,
        spaceAfter=8
    )

    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=styles["Normal"],
        fontSize=12,
        textColor=BLUE,
        spaceAfter=18
    )

    heading_style = ParagraphStyle(
        "ReportHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=16,
        textColor=NAVY,
        spaceBefore=12,
        spaceAfter=7,
        keepWithNext=True
    )

    body_style = ParagraphStyle(
        "ReportBody",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=9,
        leading=14,
        textColor=DARK_GREY,
        spaceAfter=7
    )

    bullet_style = ParagraphStyle(
        "ReportBullet",
        parent=body_style,
        leftIndent=14,
        firstLineIndent=-9,
        spaceAfter=5
    )

    table_heading_style = ParagraphStyle(
        "TableHeading",
        parent=heading_style,
        spaceBefore=10
    )

    story = []

    # --------------------------------------
    # REPORT TITLE
    # --------------------------------------

    story.append(Spacer(1, 0.35 * inch))

    story.append(
        Paragraph("AI Wireshark Agent", title_style)
    )

    story.append(
        Paragraph("Network Investigation Report", subtitle_style)
    )

    story.append(
        HRFlowable(
            width="100%",
            thickness=2,
            color=BLUE,
            spaceAfter=16
        )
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

    # --------------------------------------
    # AI-GENERATED NARRATIVE
    # --------------------------------------

    for original_line in report_text.splitlines():

        line = original_line.strip()

        if not line:
            story.append(Spacer(1, 3))
            continue

        if line.startswith("#"):

            heading = line.lstrip("#").strip()

            story.append(
                Paragraph(escape(heading), heading_style)
            )

        elif line.startswith("- ") or line.startswith("* "):

            story.append(
                Paragraph(
                    f"&bull; {escape(line[2:])}",
                    bullet_style
                )
            )

        elif re.match(r"^\d+\.\s", line):

            story.append(
                Paragraph(escape(line), heading_style)
            )

        else:

            story.append(
                Paragraph(escape(line), body_style)
            )

    # --------------------------------------
    # STRUCTURED ANALYSIS TABLES
    # --------------------------------------

    story.append(Spacer(1, 12))

    story.append(
        Paragraph("Structured Analysis Data", heading_style)
    )

    # Tool execution status
    story.append(
        Paragraph("Analysis Tool Status", table_heading_style)
    )

    status_rows = []

    for tool_name, label in TOOL_LABELS.items():

        result = analysis_results.get(tool_name)

        if not isinstance(result, dict):
            status = "Not run"
        elif result.get("status") == "success":
            status = "Successful"
        else:
            status = "Failed"

        status_rows.append([label, status])

    story.append(
        make_pdf_table(
            ["Analysis", "Status"],
            status_rows,
            [3.7 * inch, 2.0 * inch]
        )
    )

    # Protocol table
    protocols = get_successful_data(
        analysis_results,
        "analyze_protocols"
    )

    if protocols is not None:

        story.append(
            Paragraph("Protocol Distribution", table_heading_style)
        )

        rows = []

        counts = protocols.get("protocol_counts", {})
        percentages = protocols.get("protocol_percentages", {})

        for protocol, count in counts.items():

            rows.append([
                protocol.upper(),
                str(count),
                f"{percentages.get(protocol, 'N/A')}%"
            ])

        rows.append([
            "TOTAL",
            str(protocols.get("total_packets", 0)),
            "100%"
        ])

        story.append(
            make_pdf_table(
                ["Protocol", "Packets", "Percentage"],
                rows,
                [2.7 * inch, 1.3 * inch, 1.7 * inch]
            )
        )

    # IP address table
    ip_data = get_successful_data(
        analysis_results,
        "analyze_ip_activity"
    )

    if ip_data is not None:

        story.append(
            Paragraph("IP Address Activity", table_heading_style)
        )

        rows = []

        for address, stats in ip_data.get("ip_activity", {}).items():

            rows.append([
                address,
                str(stats.get("packets_sent", 0)),
                str(stats.get("packets_received", 0)),
                str(stats.get("total_packets", 0))
            ])

        story.append(
            make_pdf_table(
                ["IP Address", "Sent", "Received", "Total"],
                rows,
                [1.8 * inch, 1.2 * inch, 1.2 * inch, 1.5 * inch]
            )
        )

    # Conversation table
    conversations = get_successful_data(
        analysis_results,
        "analyze_conversations"
    )

    if conversations is not None:

        story.append(
            Paragraph("Network Conversations", table_heading_style)
        )

        rows = []

        for conversation in conversations:

            endpoints = conversation.get("endpoints", [])

            endpoint_1 = endpoints[0] if len(endpoints) > 0 else "N/A"
            endpoint_2 = endpoints[1] if len(endpoints) > 1 else "N/A"

            rows.append([
                conversation.get("protocol", "N/A"),
                endpoint_1,
                endpoint_2,
                str(conversation.get("packets", 0)),
                str(conversation.get("bytes", 0))
            ])

        if not rows:
            rows.append(["No conversations", "-", "-", "0", "0"])

        story.append(
            make_pdf_table(
                ["Protocol", "Endpoint 1", "Endpoint 2", "Packets", "Bytes"],
                rows,
                [0.8 * inch, 1.35 * inch, 1.35 * inch, 0.9 * inch, 1.1 * inch]
            )
        )

    # TCP retransmission summary
    retransmissions = get_successful_data(
        analysis_results,
        "analyze_retransmissions"
    )

    if retransmissions is not None:

        story.append(
            Paragraph("TCP Retransmissions", table_heading_style)
        )

        story.append(
            make_pdf_table(
                ["Detected retransmissions"],
                [[str(retransmissions.get("retransmission_count", 0))]],
                [2.0 * inch]
            )
        )

    # TCP handshake summary
    handshakes = get_successful_data(
        analysis_results,
        "analyze_handshakes"
    )

    if handshakes is not None:

        story.append(
            Paragraph("TCP Handshake Activity", table_heading_style)
        )

        story.append(
            make_pdf_table(
                ["Measurement", "Count"],
                [
                    ["SYN requests", str(handshakes.get("syn_requests", 0))],
                    ["SYN-ACK responses", str(handshakes.get("syn_ack_responses", 0))],
                    ["Completed handshakes", str(handshakes.get("completed_handshakes", 0))],
                    ["Incomplete handshakes", str(handshakes.get("incomplete_handshakes", 0))],
                    ["Unanswered SYN requests", str(handshakes.get("unanswered_syn_requests", 0))]
                ],
                [3.0 * inch, 1.5 * inch]
            )
        )

        attempts = handshakes.get("handshake_attempts", [])

        if attempts:
            story.append(Spacer(1, 6))
            story.append(
                Paragraph("Individual Handshake Attempts", table_heading_style)
            )

            attempt_rows = []

            attempt_cell_style = ParagraphStyle(
                "HandshakeAttemptCell",
                parent=body_style,
                fontSize=7,
                leading=9,
                spaceAfter=0
            )

            for attempt in attempts:
                stream = attempt.get("tcp_stream", attempt.get("stream", "N/A"))
                client = attempt.get("client", "N/A")
                server = attempt.get("server", "N/A")
                syn_frame = attempt.get("syn_frame", "N/A")
                syn_ack_frame = attempt.get("syn_ack_frame", "N/A")
                final_ack_frame = attempt.get("final_ack_frame", "N/A")
                status = attempt.get("status", attempt.get("classification", "N/A"))

                attempt_rows.append([
                    Paragraph(escape(str(stream)), attempt_cell_style),
                    Paragraph(escape(str(client)), attempt_cell_style),
                    Paragraph(escape(str(server)), attempt_cell_style),
                    Paragraph(
                        escape(f"{syn_frame} / {syn_ack_frame} / {final_ack_frame}"),
                        attempt_cell_style
                    ),
                    Paragraph(escape(str(status)), attempt_cell_style)
                ])

            story.append(
                make_pdf_table(
                    ["TCP Stream", "Client", "Server", "SYN / SYN-ACK / ACK Frames", "Status"],
                    attempt_rows,
                    [0.65 * inch, 1.15 * inch, 1.15 * inch, 1.45 * inch, 1.4 * inch]
                )
            )

    # DNS summary
    dns = get_successful_data(
        analysis_results,
        "analyze_dns"
    )

    if dns is not None:

        story.append(
            Paragraph("DNS Activity", table_heading_style)
        )

        story.append(
            make_pdf_table(
                ["Measurement", "Count"],
                [
                    ["DNS packets", str(dns.get("dns_packets", 0))],
                    ["Queries", str(dns.get("queries", 0))],
                    ["Responses", str(dns.get("responses", 0))]
                ],
                [3.0 * inch, 1.5 * inch]
            )
        )

        domain_rows = [
            [domain, str(count)]
            for domain, count in dns.get("domains", {}).items()
        ]

        if domain_rows:

            story.append(
                Paragraph("Queried Domains", table_heading_style)
            )

            story.append(
                make_pdf_table(
                    ["Domain", "Query Count"],
                    domain_rows,
                    [4.0 * inch, 1.5 * inch]
                )
            )

    # --------------------------------------
    # BUILD PDF
    # --------------------------------------

    document.build(
        story,
        onFirstPage=add_page_details,
        onLaterPages=add_page_details
    )

    return report_path


# ==========================================
# 9. GENERATE BOTH REPORT FORMATS
# ==========================================

def generate_reports(report_text, capture_path, analysis_results):

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    markdown_path = generate_markdown(
        report_text,
        capture_path,
        timestamp,
        analysis_results
    )

    pdf_path = generate_pdf(
        report_text,
        capture_path,
        timestamp,
        analysis_results
    )

    return {
        "markdown": markdown_path,
        "pdf": pdf_path
    }
