from __future__ import annotations
import csv
import logging
from ..models import MachineScanResult

log = logging.getLogger(__name__)


def generate_csv_report(results: list[MachineScanResult],
                        output_path: str) -> None:
    """Generate a CSV with IP, Service and Username columns."""
    with open(output_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["IP", "Service", "Username"])
        for r in results:
            for acct in r.accounts:
                # Skip informational entries like (auth: LDAP), (config), etc.
                if acct.username.startswith("("):
                    continue
                writer.writerow([r.machine.ip, acct.service_name,
                                 acct.username])
    log.info("CSV report saved to %s", output_path)
