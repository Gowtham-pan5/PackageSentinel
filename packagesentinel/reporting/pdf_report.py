from __future__ import annotations

from collections import Counter
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate,
    Spacer, Table, TableStyle,
)


PALETTE = {
    "navy": colors.HexColor("#13233B"),
    "blue": colors.HexColor("#245A91"),
    "light": colors.HexColor("#EDF3F8"),
    "muted": colors.HexColor("#5B6878"),
    "line": colors.HexColor("#D8E0E8"),
    "critical": colors.HexColor("#8D2020"),
    "high": colors.HexColor("#B5412E"),
    "medium": colors.HexColor("#A76B12"),
    "low": colors.HexColor("#39734C"),
    "info": colors.HexColor("#53677C"),
    "grey": colors.HexColor("#6B7686"),
}

VERDICT_COLOR = {"ALLOW": PALETTE["low"], "REVIEW": PALETTE["medium"], "BLOCK": PALETTE["critical"],
                  "INCOMPLETE": PALETTE["grey"]}

VERDICT_REASON = {
    "ALLOW": "Risk score is low and all required evidence (artifact integrity, sandbox install, eBPF telemetry) is present.",
    "REVIEW": "Evidence is ambiguous, or some required evidence is missing, so this release needs a human decision before adoption.",
    "BLOCK": "Evidence under the current heuristic policy indicates behavior consistent with malicious or high-risk activity.",
    "INCOMPLETE": "Required evidence could not be collected (e.g. sandbox install or eBPF telemetry failed). This is a fail-closed "
                  "status, not a safety assessment, and must not be treated as ALLOW.",
}


def _p(text: str, style: ParagraphStyle) -> Paragraph:
    return Paragraph(escape(str(text)).replace("\n", "<br/>"), style)


def _code(text: str, style: ParagraphStyle) -> Paragraph:
    safe = escape(str(text)).replace("\n", "<br/>")
    return Paragraph(safe, style)


def _styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("PS_Title", parent=base["Title"], fontName="Helvetica-Bold", fontSize=22, leading=26, textColor=PALETTE["navy"], alignment=TA_LEFT, spaceAfter=4),
        "subtitle": ParagraphStyle("PS_Subtitle", parent=base["Normal"], fontSize=9, leading=13, textColor=PALETTE["muted"], spaceAfter=8),
        "h1": ParagraphStyle("PS_H1", parent=base["Heading1"], fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=PALETTE["navy"], spaceBefore=10, spaceAfter=6),
        "h2": ParagraphStyle("PS_H2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=10, leading=13, textColor=PALETTE["blue"], spaceBefore=7, spaceAfter=4),
        "body": ParagraphStyle("PS_Body", parent=base["BodyText"], fontName="Helvetica", fontSize=8.5, leading=12, textColor=colors.HexColor("#202A35"), spaceAfter=4),
        "small": ParagraphStyle("PS_Small", parent=base["BodyText"], fontSize=7, leading=9, textColor=PALETTE["muted"], spaceAfter=2),
        "label": ParagraphStyle("PS_Label", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=7, leading=9, textColor=PALETTE["muted"]),
        "value": ParagraphStyle("PS_Value", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=10, leading=13, textColor=PALETTE["navy"]),
        "code": ParagraphStyle("PS_Code", parent=base["Code"], fontName="Courier", fontSize=7, leading=9, textColor=colors.HexColor("#182433"), wordWrap="CJK"),
        "finding": ParagraphStyle("PS_Finding", parent=base["BodyText"], fontSize=8, leading=11, textColor=colors.HexColor("#202A35")),
    }


def _footer(canvas, doc):
    canvas.saveState()
    width, _ = A4
    canvas.setStrokeColor(PALETTE["line"])
    canvas.setLineWidth(0.5)
    canvas.line(18 * mm, 14 * mm, width - 18 * mm, 14 * mm)
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(PALETTE["muted"])
    canvas.drawString(18 * mm, 9 * mm, "PackageSentinel - Research prototype - heuristic findings require analyst validation")
    canvas.drawRightString(width - 18 * mm, 9 * mm, f"Page {doc.page}")
    canvas.restoreState()


def _grid_table(rows, col_widths, s, header=True):
    data = [[Paragraph(escape(str(c)), s["small"]) for c in row] for row in rows]
    t = Table(data, colWidths=col_widths, repeatRows=1 if header else 0)
    style = [
        ("GRID", (0, 0), (-1, -1), 0.35, PALETTE["line"]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), PALETTE["navy"]), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                  ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, PALETTE["light"]])]
    t.setStyle(TableStyle(style))
    return t


def create_pdf_report(report: dict, destination: Path) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    s = _styles()
    doc = SimpleDocTemplate(
        str(destination), pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm,
        topMargin=16 * mm, bottomMargin=20 * mm, title="PackageSentinel Security Analysis",
        author="PackageSentinel Research Prototype", subject="Package release security analysis",
    )
    story = []
    story.append(_p("PackageSentinel", s["title"]))
    story.append(_p("PACKAGE RELEASE SECURITY ANALYSIS | EVIDENCE REPORT", s["subtitle"]))
    story.append(HRFlowable(width="100%", thickness=1.2, color=PALETTE["blue"], spaceAfter=10))

    verdict = str(report.get("decision", "REVIEW"))
    verdict_color = VERDICT_COLOR.get(verdict, PALETTE["muted"])
    overview = [
        [Paragraph("PACKAGE", s["label"]), Paragraph("ECOSYSTEM", s["label"]), Paragraph("RELEASE PAIR", s["label"]), Paragraph("RISK", s["label"])],
        [Paragraph(escape(f"{report.get('package')}"), s["value"]), Paragraph(escape(str(report.get("ecosystem", "")).upper()), s["value"]),
         Paragraph(escape(f"{report.get('previous_version') or 'N/A'} -> {report.get('candidate_version')}"), s["value"]),
         Paragraph(f'<font color="{verdict_color.hexval()}"><b>{escape(verdict)} - {int(report.get("risk_score", 0))}/100</b></font>', s["value"])],
    ]
    t = Table(overview, colWidths=[46 * mm, 26 * mm, 58 * mm, 44 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), PALETTE["light"]),
        ("BOX", (0, 0), (-1, -1), 0.6, PALETTE["line"]),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, PALETTE["line"]),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7), ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    story.append(t)
    story.append(Spacer(1, 8))
    story.append(_p(f"Report ID: {report.get('report_id', 'n/a')}    |    Generated: {report.get('created_at', 'n/a')}", s["small"]))

    story.append(_p("1. Executive summary", s["h1"]))
    story.append(_p(report.get("summary", "No summary available."), s["body"]))
    completeness = report.get("completeness") or {}
    status_rows = [["Evidence check", "Status"],
                   ["Candidate artifact hash verification", "PASS" if completeness.get("candidate_artifact_verified") else "MISSING"],
                   ["Predecessor artifact hash verification", "PASS" if completeness.get("previous_artifact_verified") else "MISSING"],
                   ["Candidate sandbox installation", "PASS" if completeness.get("candidate_sandbox_completed") else "INCOMPLETE"],
                   ["Predecessor sandbox installation", "PASS" if completeness.get("previous_sandbox_completed") else "INCOMPLETE"],
                   ["eBPF candidate telemetry", "PASS" if completeness.get("ebpf_candidate") else "MISSING"],
                   ["eBPF predecessor telemetry", "PASS" if completeness.get("ebpf_previous") else "MISSING"],
                   ["Complete dependency tree", "PASS" if completeness.get("dependency_tree_complete") else "INCOMPLETE"]]
    story.append(_grid_table(status_rows, [112 * mm, 64 * mm], s))

    story.append(_p("2. Requested package details", s["h1"]))
    detail_rows = [["Field", "Value"],
                   ["Package", report.get("package", "")],
                   ["Ecosystem", str(report.get("ecosystem", "")).upper()],
                   ["Candidate version", report.get("candidate_version", "")],
                   ["Previous version", report.get("previous_version") or "N/A (first observed release)"],
                   ["Candidate SHA-256", report.get("candidate_sha256") or "Not available"],
                   ["Previous SHA-256", report.get("previous_sha256") or "Not available"]]
    story.append(_grid_table(detail_rows, [60 * mm, 116 * mm], s))

    story.append(_p("3. Dependency inventory", s["h1"]))
    inventory = report.get("dependency_inventory") or []
    if not inventory:
        story.append(_p(
            "No per-dependency inventory was returned by this analysis. This report covers direct release metadata "
            "differences only (see section 7); it does not establish that the full dependency tree was analyzed.",
            s["body"]))
    else:
        inv_rows = [["Package", "Version", "Parent", "Status", "Findings", "Verdict"]]
        for dep in inventory[:200]:
            inv_rows.append([dep.get("package", ""), dep.get("version", ""), dep.get("parent") or "(direct)",
                              dep.get("analysis_status", "not_analyzed"), str(dep.get("findings_count", 0)),
                              dep.get("verdict", "INCOMPLETE")])
        story.append(_grid_table(inv_rows, [34 * mm, 22 * mm, 34 * mm, 26 * mm, 20 * mm, 30 * mm], s))
        if len(inventory) > 200:
            story.append(_p(f"... {len(inventory) - 200} additional dependency rows omitted from the PDF; see the JSON report.", s["small"]))

    story.append(_p("Artifact integrity", s["h2"]))
    integrity_rows = [
        ["Release", "SHA-256", "Registry hash verified"],
        ["Previous", report.get("previous_sha256") or "Not available", "YES" if completeness.get("previous_artifact_verified") else "NO"],
        ["Candidate", report.get("candidate_sha256") or "Not available", "YES" if completeness.get("candidate_artifact_verified") else "NO"],
    ]
    story.append(_grid_table(integrity_rows, [24 * mm, 127 * mm, 25 * mm], s))

    story.append(_p("4. Static analysis results", s["h1"]))
    findings = report.get("findings") or []
    static_findings = [f for f in findings if f.get("source") in ("static", "metadata")]
    if not static_findings:
        story.append(_p("No static rule indicators were recorded. This does not establish that the package is safe; review analysis completeness and dynamic results.", s["body"]))
    for index, finding in enumerate(static_findings, start=1):
        sev = str(finding.get("severity", "info")).lower()
        color = PALETTE.get(sev, PALETTE["info"])
        location = finding.get("file_path", "unknown")
        line = finding.get("line_number")
        loc_text = f"{location}:{line}" if line else location
        header = Paragraph(
            f'<font color="{color.hexval()}"><b>{escape(sev.upper())}</b></font>  '
            f'<b>{index}. {escape(str(finding.get("title", "Finding")))}</b>  '
            f'<font color="#5B6878">({escape(str(finding.get("rule_id", "")))})</font>', s["finding"])
        details = [header,
                   _p(f"Location: {loc_text} | Confidence: {finding.get('confidence', 'unknown')} | Introduced in candidate: {finding.get('introduced_in_candidate', False)}", s["small"]),
                   _p(f"What it does / why flagged: {finding.get('description', '')}", s["body"]),
                   _p(f"Potential impact: {finding.get('potential_impact', '')}", s["body"])]
        snippet = finding.get("code_snippet") or "(No source line available; see finding type.)"
        code_table = Table([[_code(snippet, s["code"])]], colWidths=[174 * mm])
        code_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), PALETTE["light"]),
            ("BOX", (0, 0), (-1, -1), 0.45, PALETTE["line"]),
            ("LEFTPADDING", (0, 0), (-1, -1), 7), ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        details.append(code_table)
        details.append(Spacer(1, 7))
        story.append(KeepTogether(details))

    story.append(PageBreak())
    story.append(_p("5. Runtime analysis results", s["h1"]))
    runtime = report.get("runtime") or {}
    story.append(_p(f"Previous eBPF status: {runtime.get('previous_ebpf_status', 'unknown')} | Candidate eBPF status: {runtime.get('candidate_ebpf_status', 'unknown')}", s["body"]))
    runtime_findings = [f for f in findings if f.get("source") == "runtime"]
    if runtime_findings:
        for item in runtime_findings:
            story.append(_p(f"{item.get('severity', '').upper()} - {item.get('title')}", s["h2"]))
            story.append(_p(item.get("description", ""), s["body"]))
            story.append(_p(f"Impact: {item.get('potential_impact', '')}", s["body"]))
            story.append(_code(item.get("code_snippet", ""), s["code"]))
    else:
        story.append(_p("No new eBPF behavioural difference was recorded. Check the eBPF status above: zero events with unavailable telemetry is not equivalent to clean behaviour.", s["body"]))
    events = runtime.get("new_events") or []
    if events:
        rows = [["Event", "Process", "Target", "New count"]]
        for event in events[:40]:
            rows.append([event.get("event_type", ""), event.get("process", ""), str(event.get("target", ""))[:100], str(event.get("new_count", 0))])
        story.append(_grid_table(rows, [26 * mm, 26 * mm, 102 * mm, 20 * mm], s))

    story.append(_p("6. Findings index (source file and line references)", s["h1"]))
    if not findings:
        story.append(_p("No findings were recorded.", s["body"]))
    else:
        rows = [["#", "Severity", "Title", "File", "Line", "Source"]]
        for i, f in enumerate(findings, start=1):
            rows.append([str(i), str(f.get("severity", "")).upper(), f.get("title", ""), f.get("file_path", ""),
                         str(f.get("line_number") or "-"), f.get("source", "")])
        story.append(_grid_table(rows, [8 * mm, 20 * mm, 60 * mm, 60 * mm, 12 * mm, 20 * mm], s))

    deps = report.get("dependency_changes") or {}
    dependency_section = [_p("7. Release and dependency differences", s["h1"])]
    for heading, key in (("Added dependencies", "added"), ("Removed dependencies", "removed"), ("Changed dependency declarations", "changed")):
        dependency_section.append(_p(heading, s["h2"]))
        data = deps.get(key) or {}
        dependency_section.append(_p(json_friendly(data), s["body"]))
    dependency_section.append(_p(f"Dependency coverage: {deps.get('coverage', 'unknown')}. This prototype reports direct metadata differences; transitive resolution must be completed before an installation can be treated as fully checked.", s["small"]))
    story.append(KeepTogether(dependency_section))

    story.append(_p("8. Severity summary", s["h1"]))
    counts = Counter(str(f.get("severity", "info")).lower() for f in findings)
    sev_order = ["critical", "high", "medium", "low", "info"]
    sev_rows = [["Severity", "Count"]] + [[sev.upper(), str(counts.get(sev, 0))] for sev in sev_order]
    story.append(_grid_table(sev_rows, [86 * mm, 90 * mm], s))
    story.append(_p(f"Total findings: {len(findings)} across {len({f.get('file_path') for f in findings})} source file(s).", s["small"]))

    story.append(_p("9. Overall verdict and reasoning", s["h1"]))
    story.append(_p(
        f'<font color="{verdict_color.hexval()}"><b>{escape(verdict)}</b></font> '
        f'(risk score {int(report.get("risk_score", 0))}/100, label: {escape(str(report.get("risk_label", "")))})',
        s["value"]))
    story.append(_p(VERDICT_REASON.get(verdict, "No reasoning template available for this verdict."), s["body"]))
    if report.get("analysis_complete") is False and verdict != "INCOMPLETE":
        story.append(_p(
            "Note: analysis_complete is False for this report. The decision above was still produced under the "
            "fail-closed policy; review the evidence-check table in section 1 before relying on it.", s["small"]))

    story.append(_p("Analysis coverage and limitations", s["h2"]))
    for limitation in report.get("limitations") or []:
        story.append(_p(f"- {limitation}", s["body"]))
    story.append(Spacer(1, 4))
    story.append(_p("A BLOCK decision indicates strong suspicious evidence under the current heuristic policy. REVIEW means evidence is ambiguous or incomplete. INCOMPLETE means required evidence could not be collected at all. ALLOW is reserved for a low score with all required evidence present. These decisions are research triage outcomes, not a guarantee of safety.", s["small"]))

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return destination


def json_friendly(value) -> str:
    import json
    return json.dumps(value, ensure_ascii=False, sort_keys=True) if value else "None recorded."
