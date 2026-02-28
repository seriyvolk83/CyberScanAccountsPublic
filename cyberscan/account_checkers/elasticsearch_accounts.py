from __future__ import annotations

import logging
import json
from .base_checker import AccountChecker
from ..models import Machine, ServiceAccount
from ..connection.kali_proxy import KaliProxy

log = logging.getLogger(__name__)


class ElasticsearchAccountChecker(AccountChecker):
    service_name = "Elasticsearch"

    def check_accounts(self, proxy: KaliProxy,
                       machine: Machine) -> list[ServiceAccount]:
        accounts = []

        # Try Elasticsearch security API (X-Pack)
        cmd = (
            f"curl -sk -u '{machine.username}:{machine.password}' "
            f"'https://{machine.ip}:9200/_security/user' 2>/dev/null || "
            f"curl -sk -u '{machine.username}:{machine.password}' "
            f"'http://{machine.ip}:9200/_security/user' 2>/dev/null"
        )
        output = proxy.exec_curl(cmd, timeout=15)

        try:
            data = json.loads(output)
            # API returns {"error": ...} on auth failure — skip those
            if "error" not in data:
                for username, info in data.items():
                    if isinstance(info, dict):
                        roles = ", ".join(info.get("roles", []))
                        accounts.append(ServiceAccount(
                            "Elasticsearch",
                            username,
                            f"roles={roles}",
                        ))
        except (json.JSONDecodeError, AttributeError):
            pass

        # Fallback: check elasticsearch-users file
        users_out = proxy.exec_command(
            machine,
            "elasticsearch-users list 2>/dev/null || "
            "cat /etc/elasticsearch/users 2>/dev/null",
            timeout=10,
        )
        for line in users_out.strip().split("\n"):
            line = line.strip()
            if line and ":" in line:
                parts = line.split(":")
                accounts.append(ServiceAccount(
                    "Elasticsearch",
                    parts[0].strip(),
                    f"roles={parts[1].strip()}" if len(parts) > 1 else "",
                ))

        return accounts
