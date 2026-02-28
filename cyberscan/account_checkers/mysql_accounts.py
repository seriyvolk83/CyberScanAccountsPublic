from __future__ import annotations

import logging
from .base_checker import AccountChecker
from ..models import Machine, ServiceAccount
from ..connection.kali_proxy import KaliProxy

log = logging.getLogger(__name__)


class MySQLAccountChecker(AccountChecker):
    service_name = "MySQL"

    def check_accounts(self, proxy: KaliProxy,
                       machine: Machine) -> list[ServiceAccount]:
        # Use app credentials if available, otherwise OS credentials
        db_user = machine.app_username or "root"
        db_pass = machine.app_password or machine.password

        safe_pass = db_pass.replace("'", "'\\''")
        cmd = (
            f"mysql -u {db_user} -p'{safe_pass}' "
            f"-e 'SELECT user, host FROM mysql.user;' 2>/dev/null"
        )
        output = proxy.exec_command(machine, cmd, timeout=15)

        accounts = []
        for line in output.strip().split("\n"):
            if line.startswith("user") or line.startswith("+") or not line.strip():
                continue
            parts = line.split("\t")
            if len(parts) >= 2:
                accounts.append(ServiceAccount(
                    "MySQL",
                    parts[0].strip(),
                    f"host={parts[1].strip()}",
                ))
            elif len(parts) == 1 and parts[0].strip():
                accounts.append(ServiceAccount("MySQL", parts[0].strip()))

        return accounts
