from __future__ import annotations

import logging
import re
from .base_checker import AccountChecker
from ..models import Machine, ServiceAccount
from ..connection.kali_proxy import KaliProxy

log = logging.getLogger(__name__)


class PANOSAccountChecker(AccountChecker):
    service_name = "PAN-OS"

    def applies_to(self, service):
        return service.service_name == "Firewall"

    def check_accounts(self, proxy: KaliProxy,
                       machine: Machine) -> list[ServiceAccount]:
        # Query PAN-OS XML API for administrator accounts
        output = proxy.exec_panos_api(
            machine,
            "/config/mgt-config/users",
            timeout=15,
        )

        accounts = []
        # Parse XML response: <entry name="admin">...</entry>
        for match in re.finditer(r'<entry\s+name="([^"]+)"', output):
            username = match.group(1)
            # Try to get role
            role = "admin"
            role_match = re.search(
                rf'<entry\s+name="{re.escape(username)}"[^>]*>.*?'
                r'<permissions>.*?<role-based>.*?<(\w+)',
                output, re.DOTALL,
            )
            if role_match:
                role = role_match.group(1)
            accounts.append(ServiceAccount("PAN-OS", username, f"role={role}"))

        return accounts
