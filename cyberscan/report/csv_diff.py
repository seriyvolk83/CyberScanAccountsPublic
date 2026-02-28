"""Commit and diff operations for CSV account reports."""
from __future__ import annotations
import csv
import logging
import os
import shutil
from datetime import datetime

from rich.console import Console
from rich.table import Table

log = logging.getLogger(__name__)


def commit_csv(csv_path: str, commits_dir: str) -> str:
    """Copy the current CSV report to the commits directory with a date stamp.

    Returns the path to the committed file.
    """
    if not os.path.isfile(csv_path):
        raise FileNotFoundError(f"CSV report not found: {csv_path}")

    os.makedirs(commits_dir, exist_ok=True)

    base = os.path.splitext(os.path.basename(csv_path))[0]
    date_str = datetime.now().strftime("%Y-%m-%d")
    committed_name = f"{base}_{date_str}.csv"
    committed_path = os.path.join(commits_dir, committed_name)

    # If a commit already exists for today, add a sequence number
    if os.path.exists(committed_path):
        seq = 2
        while True:
            committed_name = f"{base}_{date_str}_{seq}.csv"
            committed_path = os.path.join(commits_dir, committed_name)
            if not os.path.exists(committed_path):
                break
            seq += 1

    shutil.copy2(csv_path, committed_path)
    log.info("CSV committed to %s", committed_path)
    return committed_path


def find_latest_commit(commits_dir: str) -> str | None:
    """Find the most recent committed CSV file by modification time."""
    if not os.path.isdir(commits_dir):
        return None

    csv_files = [
        os.path.join(commits_dir, f)
        for f in os.listdir(commits_dir)
        if f.endswith(".csv")
    ]
    if not csv_files:
        return None

    return max(csv_files, key=os.path.getmtime)


def _load_csv(path: str) -> set[tuple[str, str, str]]:
    """Load a CSV file into a set of (IP, Service, Username) tuples.

    Also supports the old 2-column format (IP, Username) for backward
    compatibility with previously committed CSVs.
    """
    entries = set()
    with open(path, newline="") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        if header is None:
            return entries
        has_service = len(header) >= 3
        for row in reader:
            if has_service and len(row) >= 3:
                entries.add((row[0], row[1], row[2]))
            elif len(row) >= 2:
                entries.add((row[0], "", row[1]))
    return entries


def diff_csv(current_path: str, committed_path: str,
             hide_unchanged: bool = False) -> None:
    """Compare current CSV with committed CSV and print colored diff.

    - New accounts (in current but not in committed): RED
    - Deleted accounts (in committed but not in current): BLUE
    - Unchanged accounts: GRAY (or hidden if hide_unchanged=True)
    """
    current = _load_csv(current_path)
    committed = _load_csv(committed_path)

    added = current - committed
    removed = committed - current
    unchanged = current & committed

    console = Console()

    committed_name = os.path.basename(committed_path)
    console.print(f"\nComparing current scan with committed: [bold]{committed_name}[/bold]")
    console.print(
        f"  Added: [red]{len(added)}[/red]  |  "
        f"Removed: [blue]{len(removed)}[/blue]  |  "
        f"Unchanged: {len(unchanged)}\n"
    )

    table = Table(title="Account Differences")
    table.add_column("Status", width=10)
    table.add_column("IP", width=16)
    table.add_column("Service", width=20)
    table.add_column("Username", width=30)

    # Sort all entries for consistent output
    for ip, svc, user in sorted(added):
        table.add_row("[red]NEW[/red]", ip, svc, user, style="red")

    for ip, svc, user in sorted(removed):
        table.add_row("[blue]DELETED[/blue]", ip, svc, user, style="blue")

    if not hide_unchanged:
        for ip, svc, user in sorted(unchanged):
            table.add_row("unchanged", ip, svc, user, style="dim")

    console.print(table)
