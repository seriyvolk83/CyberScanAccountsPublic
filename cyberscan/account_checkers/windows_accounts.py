from __future__ import annotations

import logging
from .base_checker import AccountChecker
from ..models import Machine, ServiceAccount
from ..connection.kali_proxy import KaliProxy

log = logging.getLogger(__name__)


class WindowsAccountChecker(AccountChecker):
    service_name = "Windows"

    def check_accounts(self, proxy: KaliProxy,
                       machine: Machine) -> list[ServiceAccount]:
        output = proxy.exec_command(machine, "net user", timeout=15)

        accounts = []
        parsing = False
        for line in output.strip().split("\n"):
            line = line.strip()
            if "---" in line:
                parsing = True
                continue
            if parsing and line and "command completed" not in line.lower():
                # net user output has multiple usernames per line
                for username in line.split():
                    username = username.strip()
                    if username:
                        accounts.append(ServiceAccount(
                            "Windows Local",
                            username,
                        ))

        return accounts

    def applies_to(self, service):
        # Triggered by orchestrator for Windows machines
        return False
