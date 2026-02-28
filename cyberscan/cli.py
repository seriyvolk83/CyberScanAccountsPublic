from __future__ import annotations
import logging
import os
import glob as globmod
import click
from rich.progress import Progress, SpinnerColumn, TextColumn

from .config import (
    KALI_EXTERNAL_IP, KALI_USER, KALI_PASSWORD,
    DEFAULT_XLSX, DEFAULT_OUTPUT, PROGRESS_DIR, COMMITS_DIR,
)
from .models import Machine, MachineScanResult, OSType
from .inventory import parse_inventory
from .connection.ssh_manager import SSHManager
from .connection.kali_proxy import RemoteProxy, LoggingProxy
from .scanners.port_scanner import PortScanner
from .scanners.security_notes import analyse_services
from .account_checkers import get_all_checkers, get_os_checker
from .report.pdf_report import generate_pdf_report
from .report.console_report import print_report
from .report.investigation_report import generate_investigation_report
from .report.csv_report import generate_csv_report
from .report.csv_diff import commit_csv, find_latest_commit, diff_csv

log = logging.getLogger("cyberscan")


# ------------------------------------------------------------------
# Progress temp files
# ------------------------------------------------------------------

def _clean_progress_files() -> None:
    """Remove all *.tmp files from the progress directory."""
    os.makedirs(PROGRESS_DIR, exist_ok=True)
    for f in globmod.glob(os.path.join(PROGRESS_DIR, "*.tmp")):
        try:
            os.remove(f)
        except OSError:
            pass


def _write_progress_file(index: int, machine_name: str,
                         result: MachineScanResult) -> None:
    """Write a per-machine temp file so progress is visible on disk."""
    safe_name = machine_name.replace(" ", "_").replace("/", "_")
    filename = f"{index:02d}_{safe_name}.tmp"
    path = os.path.join(PROGRESS_DIR, filename)

    lines = []
    m = result.machine
    lines.append(f"Machine:    {m.name}")
    lines.append(f"IP:         {m.ip}")
    lines.append(f"FQDN:       {m.fqdn}")
    lines.append(f"Zone:       {m.zone}")
    lines.append(f"OS:         {m.os_type.value}")
    lines.append(f"Reachable:  {result.reachable}")
    lines.append(f"Ping:       {'OK' if result.ping_ok else 'BLOCKED'}")
    lines.append(f"Connection: {result.connection_method}")
    lines.append(f"Expected:   {', '.join(m.expected_services) or 'N/A'}")
    lines.append("")

    if result.errors:
        lines.append("ERRORS:")
        for err in result.errors:
            lines.append(f"  - {err}")
        lines.append("")

    if result.discovered_services:
        lines.append("SERVICES:")
        lines.append(f"  {'Port':<8} {'Process':<20} {'Service':<20} {'Expected'}")
        lines.append(f"  {'----':<8} {'-------':<20} {'-------':<20} {'--------'}")
        for svc in result.discovered_services:
            flag = "YES" if svc.is_expected else "** UNEXPECTED **"
            lines.append(
                f"  {svc.port:<8} {(svc.process_name or '-'):<20} "
                f"{svc.service_name:<20} {flag}"
            )
        lines.append("")

    if result.security_notes:
        lines.append("SECURITY NOTES:")
        for note in result.security_notes:
            lines.append(f"  - {note}")
        lines.append("")

    if result.accounts:
        lines.append("ACCOUNTS:")
        lines.append(f"  {'Service':<20} {'Username':<20} {'Details'}")
        lines.append(f"  {'-------':<20} {'--------':<20} {'-------'}")
        for acct in result.accounts:
            lines.append(
                f"  {acct.service_name:<20} {acct.username:<20} "
                f"{acct.extra_info or '-'}"
            )
        lines.append("")

    if not result.discovered_services and not result.accounts and result.reachable:
        lines.append("No services or accounts discovered.")

    # Dump executed commands and their outputs
    if result.command_log:
        lines.append("")
        lines.append("=" * 60)
        lines.append("COMMANDS EXECUTED (output shown as # comments):")
        lines.append("=" * 60)
        for cmd, output in result.command_log:
            lines.append("")
            lines.append(cmd)
            if output.strip():
                for out_line in output.strip().split("\n"):
                    lines.append(f"# {out_line}")
            else:
                lines.append("# (no output)")

    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


# ------------------------------------------------------------------
# Single-machine scan
# ------------------------------------------------------------------

def _scan_machine(
    proxy: RemoteProxy,
    machine: Machine,
    port_scanner: PortScanner,
    checkers: list,
    skip_accounts: bool,
) -> MachineScanResult:
    """Scan a single machine through the given proxy (any hop depth)."""
    result = MachineScanResult(machine=machine)
    lp = LoggingProxy(proxy)

    # Step 1a: ping (informational — does not gate the scan)
    try:
        result.ping_ok = lp.check_ping(machine)
    except Exception:
        result.ping_ok = False
    if not result.ping_ok:
        log.info("Ping failed for %s — trying direct connection anyway.",
                 machine.name)

    # Step 1b: actual connection check (SSH / crackmapexec)
    try:
        result.reachable = lp.check_reachable(machine)
    except Exception as e:
        result.errors.append(f"Connection check failed ({lp.hop_label}): {e}")

    if not result.reachable:
        result.errors.append(f"Unreachable ({lp.hop_label})")
        result.command_log = lp.command_log
        return result

    if not result.ping_ok:
        result.errors.append("Ping (ICMP) blocked — connected via SSH/SMB")

    # Step 2: scan services
    try:
        if machine.os_type.is_linux:
            result.connection_method = f"ssh {lp.hop_label}"
        elif machine.os_type.is_windows:
            result.connection_method = f"crackmapexec {lp.hop_label}"
        elif machine.os_type.is_appliance:
            result.connection_method = f"nmap+api {lp.hop_label}"
        else:
            result.connection_method = f"nmap {lp.hop_label}"

        result.discovered_services = port_scanner.scan(lp, machine)
        result.security_notes = analyse_services(result.discovered_services)
    except Exception as e:
        result.errors.append(f"Service scan error: {e}")
        log.exception("Scan failed for %s", machine.name)

    # Step 3: check accounts
    if not skip_accounts:
        # OS-level accounts
        if machine.os_type.is_linux or machine.os_type.is_windows:
            os_checker = get_os_checker(machine.os_type.is_linux)
            try:
                result.accounts.extend(
                    os_checker.check_accounts(lp, machine)
                )
            except Exception as e:
                result.errors.append(f"OS account check error: {e}")

        # Service-specific accounts (each checker runs at most once per machine)
        ran_checkers: set[str] = set()
        for svc in result.discovered_services:
            for checker in checkers:
                if checker.service_name in ran_checkers:
                    continue
                if checker.applies_to(svc):
                    ran_checkers.add(checker.service_name)
                    try:
                        accts = checker.check_accounts(lp, machine)
                        result.accounts.extend(accts)
                    except Exception as e:
                        result.errors.append(
                            f"Account check ({checker.service_name}): {e}"
                        )

        # Deduplicate accounts
        seen = set()
        unique = []
        for acct in result.accounts:
            key = (acct.service_name, acct.username)
            if key not in seen:
                seen.add(key)
                unique.append(acct)
        result.accounts = unique

    result.command_log = lp.command_log
    return result


# ------------------------------------------------------------------
# CLI
# ------------------------------------------------------------------

@click.command()
@click.option(
    "--xlsx", default=DEFAULT_XLSX,
    help="Path to the Service Catalog xlsx file.",
)
@click.option(
    "--local", "local_mode", is_flag=True,
    help="Run from the current machine (no SSH to a remote base node). "
         "Use this when you are already on the Kali / jump host.",
)
@click.option(
    "--kali-host", default=KALI_EXTERNAL_IP,
    help="IP of the remote base node to SSH into (ignored with --local).",
)
@click.option(
    "--kali-user", default=KALI_USER,
    help="SSH username for the remote base node (ignored with --local).",
)
@click.option(
    "--kali-pass", default=KALI_PASSWORD,
    help="SSH password for the remote base node (ignored with --local).",
)
@click.option(
    "--output", "-o", default=DEFAULT_OUTPUT,
    help="Output PDF report path.",
)
@click.option(
    "--skip-accounts", is_flag=True,
    help="Skip account enumeration (service scan only).",
)
@click.option(
    "--target", "-t", multiple=True,
    help="Scan only specific machine(s) by name or IP. Can repeat.",
)
@click.option(
    "--skip-round2", is_flag=True,
    help="Skip Round 2 (gateway hopping for unreachable machines).",
)
@click.option(
    "--commit", "do_commit", is_flag=True,
    help="Store the current CSV report with a date stamp for later comparison.",
)
@click.option(
    "--diff", "do_diff", is_flag=True,
    help="Compare current CSV with the last committed CSV and show changes.",
)
@click.option(
    "--hide-unchanged", is_flag=True,
    help="In diff mode, hide accounts that haven't changed.",
)
@click.option(
    "--verbose", "-v", is_flag=True, help="Enable verbose logging.",
)
def scan(xlsx, local_mode, kali_host, kali_user, kali_pass, output,
         skip_accounts, target, skip_round2, do_commit, do_diff,
         hide_unchanged, verbose):
    """CyberScan Accounts - Account discovery and authorization analysis.

    Discovers services running on each machine, enumerates accounts per
    service, and analyses authentication/authorization setup.

    Round 1: scan every machine directly from the base node.
    Round 2: for unreachable machines, hop through every reachable
             Linux machine as a gateway until one can reach the target.

    Use --local when running directly on the Kali / jump host.
    Otherwise the tool SSHes into --kali-host first.
    """
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    # Suppress noisy Paramiko transport logs (Connected/Auth messages)
    logging.getLogger("paramiko").setLevel(
        logging.DEBUG if verbose else logging.WARNING
    )

    # Parse inventory
    log.info("Parsing inventory from %s", xlsx)
    machines = parse_inventory(xlsx)
    log.info("Found %d machines in inventory.", len(machines))

    # Filter if specific targets requested
    if target:
        targets_lower = [t.lower() for t in target]
        machines = [
            m for m in machines
            if m.name.lower() in targets_lower or m.ip in target
        ]
        log.info("Filtered to %d target(s).", len(machines))

    if not machines:
        click.echo("No machines to scan. Check your xlsx or --target filter.")
        return

    # Build the SSHManager
    if local_mode:
        ssh_mgr = SSHManager(local=True)
        base_label = "local machine"
    else:
        ssh_mgr = SSHManager(kali_host, kali_user, kali_pass)
        base_label = f"remote base ({kali_host})"

    try:
        ssh_mgr.connect()
    except Exception as e:
        click.echo(f"Failed to connect to {base_label}: {e}")
        return

    # Clean old progress files before starting
    _clean_progress_files()

    port_scanner = PortScanner()
    checkers = get_all_checkers()
    n_total = len(machines)

    # ------------------------------------------------------------------
    # ROUND 1: base node → each machine directly
    # ------------------------------------------------------------------
    base_proxy = RemoteProxy(ssh_mgr, gateway=None)
    results: dict[str, MachineScanResult] = {}
    round1_results: dict[str, MachineScanResult] = {}
    unreachable_machines: list[Machine] = []

    click.echo(
        f"\n=== Round 1: scanning {n_total} machine(s) "
        f"from {base_label} ==="
    )
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=False,
    ) as progress:
        task = progress.add_task("Round 1 ...", total=n_total)

        for i, machine in enumerate(machines, start=1):
            progress.update(
                task,
                description=(
                    f"Round 1 ({i}/{n_total}): "
                    f"{machine.name} ({machine.ip})"
                ),
            )
            result = _scan_machine(
                base_proxy, machine, port_scanner, checkers, skip_accounts,
            )
            if result.reachable:
                results[machine.ip] = result
            else:
                unreachable_machines.append(machine)
                round1_results[machine.ip] = result

            _write_progress_file(i, machine.name, result)
            ssh_mgr.close_hop_cache()
            progress.advance(task)

    if unreachable_machines:
        click.echo(
            f"\n{len(unreachable_machines)} machine(s) unreachable "
            f"from {base_label}: "
            + ", ".join(m.name for m in unreachable_machines)
        )
    else:
        click.echo(f"\nAll machines reachable from {base_label}.")

    # ------------------------------------------------------------------
    # ROUND 2: for unreachable machines, try hopping through every
    # reachable Linux machine as a gateway
    # ------------------------------------------------------------------
    if unreachable_machines and skip_round2:
        click.echo("\nRound 2 skipped (--skip-round2).")
        # Add unreachable machines to results so they appear in the report
        for machine in unreachable_machines:
            r1 = round1_results.get(machine.ip)
            if r1:
                results[machine.ip] = r1
            else:
                result = MachineScanResult(machine=machine)
                result.errors.append(f"Unreachable from {base_label}")
                results[machine.ip] = result

    if unreachable_machines and not skip_round2:
        gateways = [
            r.machine for r in results.values()
            if r.reachable and r.machine.os_type.is_linux
        ]
        n_unreach = len(unreachable_machines)

        click.echo(
            f"\n=== Round 2: trying {len(gateways)} gateway(s) for "
            f"{n_unreach} unreachable machine(s) ==="
        )

        still_unreachable: list[Machine] = []

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            transient=False,
        ) as progress:
            task = progress.add_task("Round 2 ...", total=n_unreach)

            for j, machine in enumerate(unreachable_machines, start=1):
                found_gateway = False
                # Start with Round 1 commands so they're visible
                r1_log = round1_results.get(machine.ip)
                r1_cmds = r1_log.command_log if r1_log else []
                # Collect gateway-probe commands for the log
                probe_log: list[tuple[str, str]] = []

                for gw in gateways:
                    progress.update(
                        task,
                        description=(
                            f"Round 2 ({j}/{n_unreach}): "
                            f"{machine.name} ({machine.ip}) "
                            f"via {gw.name}({gw.ip})"
                        ),
                    )
                    gw_proxy = RemoteProxy(ssh_mgr, gateway=gw)
                    gw_lp = LoggingProxy(gw_proxy)

                    # Fast check: ping from gateway (2s timeout)
                    try:
                        pingable = gw_lp.check_ping(machine)
                    except Exception:
                        pingable = False

                    if not pingable:
                        # Not routable from this gateway — skip
                        probe_log.extend(gw_lp.command_log)
                        ssh_mgr.close_hop_cache()
                        continue

                    # Ping OK — verify with SSH/CME connection (short timeout)
                    try:
                        out = gw_lp.exec_command(machine, "echo __ALIVE__", timeout=8)
                        reachable = "__ALIVE__" in out
                    except Exception:
                        reachable = False

                    probe_log.extend(gw_lp.command_log)
                    ssh_mgr.close_hop_cache()

                    if not reachable:
                        continue

                    log.info(
                        "%s reachable via gateway %s",
                        machine.name, gw.name,
                    )
                    result = _scan_machine(
                        gw_proxy, machine, port_scanner, checkers,
                        skip_accounts,
                    )
                    # Prepend Round 1 + gateway probe commands to the scan log
                    result.command_log = r1_cmds + probe_log + result.command_log
                    results[machine.ip] = result
                    found_gateway = True

                    # Overwrite the Round 1 temp file with real results
                    orig_idx = next(
                        k for k, m in enumerate(machines, 1)
                        if m.ip == machine.ip
                    )
                    _write_progress_file(orig_idx, machine.name, result)
                    break

                if not found_gateway:
                    result = MachineScanResult(machine=machine)
                    result.errors.append(
                        f"Unreachable from {base_label} and all gateways"
                    )
                    result.command_log = r1_cmds + probe_log
                    results[machine.ip] = result
                    still_unreachable.append(machine)

                    orig_idx = next(
                        k for k, m in enumerate(machines, 1)
                        if m.ip == machine.ip
                    )
                    _write_progress_file(orig_idx, machine.name, result)

                ssh_mgr.close_hop_cache()
                progress.advance(task)

        if still_unreachable:
            click.echo(
                f"\n{len(still_unreachable)} machine(s) still unreachable "
                f"after Round 2: "
                + ", ".join(m.name for m in still_unreachable)
            )
        else:
            click.echo(
                "\nAll previously unreachable machines reached via gateways."
            )

    # ------------------------------------------------------------------
    # Produce reports
    # ------------------------------------------------------------------
    ordered_results = [results[m.ip] for m in machines if m.ip in results]

    print_report(ordered_results)

    try:
        generate_pdf_report(ordered_results, output)
        click.echo(f"\nPDF report saved to: {output}")
    except Exception as e:
        click.echo(f"\nFailed to generate PDF: {e}")
        log.exception("PDF generation failed")

    csv_path = os.path.splitext(output)[0] + ".csv"
    try:
        generate_csv_report(ordered_results, csv_path)
        click.echo(f"CSV report saved to: {csv_path}")
    except Exception as e:
        click.echo(f"Failed to generate CSV: {e}")
        log.exception("CSV generation failed")

    investigation_path = os.path.join(PROGRESS_DIR, "investigation.md")
    try:
        generate_investigation_report(ordered_results, investigation_path)
        click.echo(f"Investigation report: {investigation_path}")
    except Exception as e:
        click.echo(f"Failed to generate investigation report: {e}")
        log.exception("Investigation report failed")

    # --commit: store CSV with date stamp
    if do_commit:
        try:
            committed = commit_csv(csv_path, COMMITS_DIR)
            click.echo(f"CSV committed to: {committed}")
        except Exception as e:
            click.echo(f"Failed to commit CSV: {e}")
            log.exception("CSV commit failed")

    # --diff: compare current CSV with last committed CSV
    if do_diff:
        latest = find_latest_commit(COMMITS_DIR)
        if latest is None:
            click.echo(
                "\nNo committed CSV found. "
                "Run with --commit first to store a baseline."
            )
        elif not os.path.isfile(csv_path):
            click.echo(f"\nCurrent CSV not found: {csv_path}")
        else:
            diff_csv(csv_path, latest, hide_unchanged=hide_unchanged)

    click.echo(f"Progress files available in: {PROGRESS_DIR}/")
    ssh_mgr.close()
