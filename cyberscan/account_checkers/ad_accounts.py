from __future__ import annotations

import logging
import re
from .base_checker import AccountChecker
from ..models import Machine, ServiceAccount
from ..connection.kali_proxy import KaliProxy

log = logging.getLogger(__name__)


class ADAccountChecker(AccountChecker):
    service_name = "Active Directory"

    def applies_to(self, service):
        return service.service_name in ("LDAP", "LDAPS", "SMB")

    def check_accounts(self, proxy: KaliProxy,
                       machine: Machine) -> list[ServiceAccount]:
        # Use rpcclient from Kali to enumerate domain users
        output = proxy.exec_rpcclient(machine, "enumdomusers", timeout=20)

        accounts = []
        for line in output.strip().split("\n"):
            # Format: user:[username] rid:[0x1f4]
            match = re.search(r"user:\[([^\]]+)\]\s+rid:\[([^\]]+)\]", line)
            if match:
                accounts.append(ServiceAccount(
                    "Active Directory",
                    match.group(1),
                    f"rid={match.group(2)}",
                ))

        # Also try to enumerate domain groups
        groups_output = proxy.exec_rpcclient(machine, "enumdomgroups",
                                             timeout=20)
        for line in groups_output.strip().split("\n"):
            match = re.search(r"group:\[([^\]]+)\]\s+rid:\[([^\]]+)\]", line)
            if match:
                accounts.append(ServiceAccount(
                    "AD Group",
                    match.group(1),
                    f"rid={match.group(2)}",
                ))

        return accounts
