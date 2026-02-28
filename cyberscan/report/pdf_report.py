import logging
import re
from datetime import datetime
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak,
)

log = logging.getLogger(__name__)


def _anchor_name(machine_name: str) -> str:
    """Create a safe anchor name from a machine name."""
    return re.sub(r"[^a-zA-Z0-9_]", "_", machine_name)


def generate_pdf_report(results: list, output_path: str) -> None:
    """Generate a PDF scan report with service and account listings."""
    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        topMargin=20 * mm,
        bottomMargin=20 * mm,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CustomTitle", parent=styles["Title"], fontSize=22, spaceAfter=10,
    )
    heading_style = ParagraphStyle(
        "CustomHeading", parent=styles["Heading2"], fontSize=14,
        spaceBefore=12, spaceAfter=6,
    )
    sub_heading = ParagraphStyle(
        "SubHeading", parent=styles["Heading3"], fontSize=11,
        spaceBefore=8, spaceAfter=4,
    )
    normal = styles["Normal"]

    # Style for clickable machine names in the summary table
    link_cell_style = ParagraphStyle(
        "LinkCell", parent=normal, fontSize=8,
        textColor=colors.HexColor("#1a5276"),
    )

    elements = []

    # --- Title page ---
    elements.append(Paragraph("Account Discovery Report", title_style))
    elements.append(Paragraph("Domain: ldil.vle.fi", normal))
    elements.append(Paragraph(
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", normal,
    ))
    elements.append(Spacer(1, 10 * mm))

    # --- Summary table ---
    elements.append(Paragraph("Summary", heading_style))
    summary_data = [["Machine", "IP", "Zone", "Status", "Services",
                     "Unexpected", "Accounts"]]
    summary_styles = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("ALIGN", (3, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.white, colors.HexColor("#ecf0f1")]),
    ]

    for i, r in enumerate(results, start=1):
        unexpected = sum(
            1 for s in r.discovered_services if not s.is_expected
        )
        if r.reachable:
            status = "UP" if r.ping_ok else "UP (no ping)"
        else:
            status = "DOWN"

        # First column is a clickable link to the detail page
        anchor = _anchor_name(r.machine.name)
        machine_link = Paragraph(
            f'<a href="#{anchor}">{r.machine.name}</a>',
            link_cell_style,
        )

        summary_data.append([
            machine_link,
            r.machine.ip,
            r.machine.zone,
            status,
            str(len(r.discovered_services)),
            str(unexpected),
            str(len(r.accounts)),
        ])

        # Highlight row if unreachable
        if not r.reachable:
            summary_styles.append(
                ("BACKGROUND", (0, i), (-1, i), colors.HexColor("#fadbd8"))
            )
        elif unexpected > 0:
            summary_styles.append(
                ("BACKGROUND", (5, i), (5, i), colors.HexColor("#e74c3c"))
            )
            summary_styles.append(
                ("TEXTCOLOR", (5, i), (5, i), colors.white)
            )

    col_widths = [55, 60, 40, 35, 45, 55, 45]
    t = Table(summary_data, colWidths=[w * mm / 2.5 for w in col_widths])
    t.setStyle(TableStyle(summary_styles))
    elements.append(t)
    elements.append(PageBreak())

    # --- Per-machine detail pages ---
    for r in results:
        m = r.machine
        anchor = _anchor_name(m.name)
        elements.append(Paragraph(
            f'<a name="{anchor}"/>{m.name} ({m.ip})', heading_style,
        ))
        elements.append(Paragraph(
            f"Zone: {m.zone} | OS: {m.os_type.value} | "
            f"FQDN: {m.fqdn}", normal,
        ))
        elements.append(Paragraph(
            f"Expected services: {', '.join(m.expected_services) or 'N/A'}",
            normal,
        ))
        elements.append(Paragraph(
            f"Status: {'Reachable' if r.reachable else 'UNREACHABLE'}"
            f"{'' if r.ping_ok else ' (ICMP blocked)'} | "
            f"Connection: {r.connection_method}",
            normal,
        ))

        if r.errors:
            elements.append(Paragraph("Errors:", sub_heading))
            for err in r.errors:
                elements.append(Paragraph(
                    f"- {err}", normal,
                ))

        # Services table
        if r.discovered_services:
            elements.append(Spacer(1, 3 * mm))
            elements.append(Paragraph("Discovered Services", sub_heading))
            svc_data = [["Port", "Process", "Service", "Expected"]]
            svc_styles = [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#34495e")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("ALIGN", (0, 0), (0, -1), "CENTER"),
            ]

            for j, svc in enumerate(r.discovered_services, start=1):
                expected_text = "YES" if svc.is_expected else "UNEXPECTED"
                svc_data.append([
                    str(svc.port),
                    svc.process_name or "-",
                    svc.service_name,
                    expected_text,
                ])
                if not svc.is_expected:
                    svc_styles.append(
                        ("BACKGROUND", (0, j), (-1, j),
                         colors.HexColor("#fadbd8"))
                    )
                    svc_styles.append(
                        ("TEXTCOLOR", (3, j), (3, j),
                         colors.HexColor("#c0392b"))
                    )

            svc_table = Table(svc_data, colWidths=[40, 80, 80, 60])
            svc_table.setStyle(TableStyle(svc_styles))
            elements.append(svc_table)

        # Security notes
        if r.security_notes:
            elements.append(Spacer(1, 3 * mm))
            elements.append(Paragraph("Security Notes", sub_heading))
            for note in r.security_notes:
                elements.append(Paragraph(
                    f"&#8226; {note}", ParagraphStyle(
                        "SecurityNote", parent=normal, fontSize=8,
                        textColor=colors.HexColor("#c0392b"),
                        spaceBefore=2, spaceAfter=2,
                    ),
                ))

        # Accounts table
        if r.accounts:
            elements.append(Spacer(1, 3 * mm))
            elements.append(Paragraph("Accounts Found", sub_heading))
            acct_data = [["Service", "Username", "Details"]]
            acct_styles = [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a5276")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1),
                 [colors.white, colors.HexColor("#d6eaf8")]),
            ]
            for acct in r.accounts:
                acct_data.append([
                    acct.service_name,
                    acct.username,
                    acct.extra_info or "-",
                ])

            acct_table = Table(acct_data, colWidths=[70, 80, 110])
            acct_table.setStyle(TableStyle(acct_styles))
            elements.append(acct_table)

        if not r.discovered_services and not r.accounts:
            elements.append(Paragraph(
                "No services or accounts discovered.", normal,
            ))

        elements.append(PageBreak())

    doc.build(elements)
    log.info("PDF report saved to %s", output_path)
