from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text


def print_report(results: list) -> None:
    """Print a nicely formatted scan report to the terminal."""
    console = Console()

    console.print()
    console.print(Panel.fit(
        "[bold]Account Discovery Report[/bold]\n"
        "[dim]Domain: ldil.vle.fi[/dim]",
        border_style="blue",
    ))
    console.print()

    # Summary table
    summary = Table(title="Account Discovery Summary", show_lines=True)
    summary.add_column("Machine", style="cyan", no_wrap=True)
    summary.add_column("IP", style="dim")
    summary.add_column("Zone")
    summary.add_column("Status", justify="center")
    summary.add_column("Services", justify="center")
    summary.add_column("Unexpected", justify="center")
    summary.add_column("Accounts", justify="center")

    for r in results:
        unexpected = sum(1 for s in r.discovered_services if not s.is_expected)
        if r.reachable:
            if r.ping_ok:
                status = Text("UP", style="green")
            else:
                status = Text("UP (no ping)", style="yellow")
        else:
            status = Text("DOWN", style="red bold")
        unexp_text = Text(str(unexpected), style="red bold" if unexpected > 0 else "green")

        summary.add_row(
            r.machine.name,
            r.machine.ip,
            r.machine.zone,
            status,
            str(len(r.discovered_services)),
            unexp_text,
            str(len(r.accounts)),
        )

    console.print(summary)
    console.print()

    # Detail per machine
    for r in results:
        m = r.machine
        header = f"{m.name} ({m.ip}) - {m.zone}"
        if not r.reachable:
            console.print(f"[red bold]{header} - UNREACHABLE[/red bold]")
            if r.errors:
                for err in r.errors:
                    console.print(f"  [red]Error: {err}[/red]")
            console.print()
            continue

        console.print(f"[bold cyan]{header}[/bold cyan]")
        console.print(f"  OS: {m.os_type.value} | Connection: {r.connection_method}")
        console.print(f"  Expected: {', '.join(m.expected_services) or 'N/A'}")

        if r.discovered_services:
            svc_table = Table(show_lines=False, box=None, padding=(0, 1))
            svc_table.add_column("Port", style="dim", justify="right")
            svc_table.add_column("Process")
            svc_table.add_column("Service")
            svc_table.add_column("Status")

            for svc in r.discovered_services:
                if svc.is_expected:
                    status_text = Text("OK", style="green")
                else:
                    status_text = Text("UNEXPECTED", style="red bold")
                svc_table.add_row(
                    str(svc.port),
                    svc.process_name or "-",
                    svc.service_name,
                    status_text,
                )
            console.print(svc_table)

        if r.accounts:
            acct_table = Table(show_lines=False, box=None, padding=(0, 1))
            acct_table.add_column("Service", style="blue")
            acct_table.add_column("Username", style="yellow")
            acct_table.add_column("Details", style="dim")
            for acct in r.accounts:
                acct_table.add_row(
                    acct.service_name,
                    acct.username,
                    acct.extra_info or "-",
                )
            console.print("  [bold]Accounts:[/bold]")
            console.print(acct_table)

        if r.security_notes:
            console.print("  [bold red]Security Notes:[/bold red]")
            for note in r.security_notes:
                console.print(f"  [red]  - {note}[/red]")

        if r.errors:
            for err in r.errors:
                console.print(f"  [yellow]Warning: {err}[/yellow]")

        console.print()
