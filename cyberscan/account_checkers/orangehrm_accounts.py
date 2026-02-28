from __future__ import annotations

import logging
from .base_checker import AccountChecker
from ..models import Machine, ServiceAccount
from ..connection.kali_proxy import KaliProxy

log = logging.getLogger(__name__)


class OrangeHRMAccountChecker(AccountChecker):
    service_name = "OrangeHRM"

    def applies_to(self, service):
        return service.service_name in ("OrangeHRM", "HTTP", "PHP-FPM")

    def check_accounts(self, proxy: KaliProxy,
                       machine: Machine) -> list[ServiceAccount]:
        # Query OrangeHRM database for users
        # OrangeHRM uses MySQL/MariaDB, table: ohrm_user
        for db_name in ["orangehrm", "ohrm", "bitnami_orangehrm"]:
            safe_pass = machine.password.replace("'", "'\\''")
            cmd = (
                f"mysql -u root -p'{safe_pass}' {db_name} "
                f"-e 'SELECT user_name, user_role_id, status FROM ohrm_user;' "
                f"2>/dev/null"
            )
            output = proxy.exec_command(machine, cmd, timeout=15)
            if "user_name" in output or output.strip():
                return self._parse_output(output)

        return []

    def _parse_output(self, output: str) -> list[ServiceAccount]:
        accounts = []
        for line in output.strip().split("\n"):
            if line.startswith("user_name") or not line.strip():
                continue
            parts = line.split("\t")
            if len(parts) >= 3:
                role = "Admin" if parts[1].strip() == "1" else "ESS"
                accounts.append(ServiceAccount(
                    "OrangeHRM",
                    parts[0].strip(),
                    f"role={role}, status={parts[2].strip()}",
                ))
        return accounts
