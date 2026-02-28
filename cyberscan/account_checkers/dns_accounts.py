from __future__ import annotations

import logging
from .base_checker import AccountChecker
from ..models import Machine, ServiceAccount
from ..connection.kali_proxy import KaliProxy

log = logging.getLogger(__name__)


class DNSAccountChecker(AccountChecker):
    service_name = "Bind"

    def check_accounts(self, proxy: KaliProxy,
                       machine: Machine) -> list[ServiceAccount]:
        accounts = []

        # Check for TSIG keys in named.conf
        output = proxy.exec_command(
            machine,
            "grep -r 'key\\|allow-transfer\\|allow-update' "
            "/etc/named.conf /etc/named/ 2>/dev/null | head -20",
            timeout=10,
        )

        for line in output.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            if "key " in line.lower() and "{" in line:
                # key "tsig-key" { ... }
                parts = line.split('"')
                if len(parts) >= 2:
                    accounts.append(ServiceAccount(
                        "BIND DNS", parts[1], "type=TSIG key"))

        # Check rndc key
        rndc_out = proxy.exec_command(
            machine,
            "cat /etc/rndc.key 2>/dev/null",
            timeout=10,
        )
        if "key" in rndc_out:
            accounts.append(ServiceAccount(
                "BIND DNS", "rndc-key", "type=rndc control key"))

        return accounts
