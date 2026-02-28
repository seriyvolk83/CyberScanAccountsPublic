from __future__ import annotations

import logging
import re
from .base_checker import AccountChecker
from ..models import Machine, ServiceAccount
from ..connection.kali_proxy import KaliProxy

log = logging.getLogger(__name__)


class MagentoAccountChecker(AccountChecker):
    service_name = "Magento"

    def applies_to(self, service):
        return service.service_name in ("Magento", "HTTP", "PHP-FPM")

    def check_accounts(self, proxy: KaliProxy,
                       machine: Machine) -> list[ServiceAccount]:
        # Find Magento DB config
        config = proxy.exec_command(
            machine,
            "cat /var/www/html/app/etc/local.xml 2>/dev/null || "
            "cat /var/www/html/app/etc/env.php 2>/dev/null",
            timeout=10,
        )

        # Extract DB credentials from local.xml (Magento 1.x)
        db_host = self._extract_xml(config, "host") or "localhost"
        db_user = self._extract_xml(config, "username") or "root"
        db_pass = self._extract_xml(config, "password") or machine.password
        db_name = self._extract_xml(config, "dbname") or "magento"

        safe_pass = db_pass.replace("'", "'\\''")
        cmd = (
            f"mysql -u {db_user} -p'{safe_pass}' -h {db_host} {db_name} "
            f"-e 'SELECT username, email, is_active FROM admin_user;' "
            f"2>/dev/null"
        )
        output = proxy.exec_command(machine, cmd, timeout=15)

        accounts = []
        for line in output.strip().split("\n"):
            if line.startswith("username") or not line.strip():
                continue
            parts = line.split("\t")
            if len(parts) >= 3:
                accounts.append(ServiceAccount(
                    "Magento",
                    parts[0].strip(),
                    f"email={parts[1].strip()}, active={parts[2].strip()}",
                ))

        return accounts

    @staticmethod
    def _extract_xml(content: str, tag: str) -> str:
        match = re.search(rf"<{tag}>\s*<!\[CDATA\[([^\]]*)\]\]>\s*</{tag}>",
                          content)
        if not match:
            match = re.search(rf"<{tag}>([^<]*)</{tag}>", content)
        return match.group(1).strip() if match else ""
