from __future__ import annotations

import logging
from .base_checker import AccountChecker
from ..models import Machine, ServiceAccount
from ..connection.kali_proxy import KaliProxy

log = logging.getLogger(__name__)


class LinuxAccountChecker(AccountChecker):
    service_name = "Linux"

    def check_accounts(self, proxy: KaliProxy,
                       machine: Machine) -> list[ServiceAccount]:
        output = proxy.exec_command(machine, "cat /etc/passwd", timeout=10)
        accounts = []
        for line in output.strip().split("\n"):
            parts = line.split(":")
            if len(parts) < 7:
                continue
            username = parts[0]
            uid = int(parts[2]) if parts[2].isdigit() else -1
            shell = parts[6]
            # Only include real users: root or uid >= 1000 with a login shell
            if uid == 0 or (uid >= 1000 and "/nologin" not in shell
                            and "/false" not in shell):
                accounts.append(ServiceAccount(
                    "Linux OS",
                    username,
                    f"uid={uid}, shell={shell.strip()}",
                ))
        return accounts

    def applies_to(self, service):
        # Always runs on Linux machines — triggered by the orchestrator
        return False
