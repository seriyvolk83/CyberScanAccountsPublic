from __future__ import annotations

import logging
import json
from .base_checker import AccountChecker
from ..models import Machine, ServiceAccount
from ..connection.kali_proxy import KaliProxy

log = logging.getLogger(__name__)


class ZammadAccountChecker(AccountChecker):
    service_name = "Zammad"

    def check_accounts(self, proxy: KaliProxy,
                       machine: Machine) -> list[ServiceAccount]:
        accounts = []

        # Try Zammad REST API
        safe_pass = machine.app_password.replace("'", "'\\''")
        # Authenticate to get a token
        auth_cmd = (
            f"curl -sk -H 'Content-Type: application/json' "
            f"-d '{{\"username\":\"{machine.app_username}\","
            f"\"password\":\"{safe_pass}\"}}' "
            f"'https://{machine.ip}/api/v1/signin' 2>/dev/null || "
            f"curl -sk -H 'Content-Type: application/json' "
            f"-d '{{\"username\":\"{machine.app_username}\","
            f"\"password\":\"{safe_pass}\"}}' "
            f"'http://{machine.ip}/api/v1/signin' 2>/dev/null"
        )
        auth_out = proxy.exec_curl(auth_cmd, timeout=15)

        # Try basic auth directly
        users_cmd = (
            f"curl -sk -u '{machine.app_username}:{safe_pass}' "
            f"'https://{machine.ip}/api/v1/users' 2>/dev/null || "
            f"curl -sk -u '{machine.app_username}:{safe_pass}' "
            f"'http://{machine.ip}/api/v1/users' 2>/dev/null"
        )
        users_out = proxy.exec_curl(users_cmd, timeout=15)

        try:
            users = json.loads(users_out)
            if isinstance(users, list):
                for u in users:
                    accounts.append(ServiceAccount(
                        "Zammad",
                        u.get("login", u.get("email", "")),
                        f"email={u.get('email', '')}, "
                        f"active={u.get('active', '')}",
                    ))
        except (json.JSONDecodeError, TypeError):
            log.debug("Could not parse Zammad API response for %s",
                      machine.name)

        return accounts
