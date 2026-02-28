from __future__ import annotations
import os
import logging
from ..models import MachineScanResult

log = logging.getLogger(__name__)


def generate_investigation_report(results: list[MachineScanResult],
                                  output_path: str) -> None:
    """Generate a Markdown report with per-machine errors and full command logs
    for further investigation."""
    lines: list[str] = []
    lines.append("# Account Investigation Report")
    lines.append("")
    lines.append("Machines with errors, authentication failures, or issues "
                 "that need manual follow-up.")
    lines.append("")

    # Collect machines that have errors or are unreachable
    machines_with_issues = [
        r for r in results
        if r.errors or not r.reachable
    ]

    if not machines_with_issues:
        lines.append("**No issues found.** All machines scanned successfully.")
        _write(lines, output_path)
        return

    # Summary table
    lines.append("## Summary")
    lines.append("")
    lines.append("| # | Machine | IP | Zone | Status | Issues |")
    lines.append("|---|---------|-----|------|--------|--------|")
    for i, r in enumerate(machines_with_issues, 1):
        m = r.machine
        status = "Reachable" if r.reachable else "**UNREACHABLE**"
        issue_count = len(r.errors)
        lines.append(f"| {i} | {m.name} | {m.ip} | {m.zone} | {status} | {issue_count} |")
    lines.append("")

    # Detail per machine
    lines.append("---")
    lines.append("")
    for r in machines_with_issues:
        m = r.machine
        lines.append(f"## {m.name} ({m.ip})")
        lines.append("")
        lines.append(f"- **FQDN:** {m.fqdn}")
        lines.append(f"- **Zone:** {m.zone}")
        lines.append(f"- **OS:** {m.os_type.value}")
        lines.append(f"- **Reachable:** {r.reachable}")
        lines.append(f"- **Ping:** {'OK' if r.ping_ok else 'BLOCKED'}")
        lines.append(f"- **Connection:** {r.connection_method}")
        lines.append(f"- **Expected services:** {', '.join(m.expected_services) or 'N/A'}")
        lines.append("")

        if r.errors:
            lines.append("### Errors")
            lines.append("")
            for err in r.errors:
                lines.append(f"- {err}")
            lines.append("")

        if r.security_notes:
            lines.append("### Security Notes")
            lines.append("")
            for note in r.security_notes:
                lines.append(f"- {note}")
            lines.append("")

        if r.command_log:
            lines.append("### Commands Executed")
            lines.append("")
            for cmd, output in r.command_log:
                lines.append("```bash")
                lines.append(cmd)
                lines.append("```")
                if output.strip():
                    lines.append("")
                    lines.append("**Output:**")
                    lines.append("```")
                    lines.append(output.strip())
                    lines.append("```")
                else:
                    lines.append("")
                    lines.append("*(no output)*")
                lines.append("")

        lines.append("---")
        lines.append("")

    _write(lines, output_path)


def _write(lines: list[str], path: str) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    log.info("Investigation report written to %s", path)
