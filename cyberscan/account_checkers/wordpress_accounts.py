from __future__ import annotations

import logging
import re
from .base_checker import AccountChecker
from ..models import Machine, ServiceAccount
from ..connection.kali_proxy import KaliProxy

log = logging.getLogger(__name__)


class WordPressAccountChecker(AccountChecker):
    service_name = "WordPress"

    def applies_to(self, service):
        return service.service_name in ("WordPress", "HTTP", "PHP-FPM")

    def check_accounts(self, proxy: KaliProxy,
                       machine: Machine) -> list[ServiceAccount]:
        # Try wp-cli first
        for wp_path in ["/var/www/html", "/usr/share/nginx/html",
                        "/var/www/wordpress"]:
            output = proxy.exec_command(
                machine,
                f"wp user list --allow-root --fields=user_login,user_email,roles "
                f"--format=csv --path={wp_path} 2>/dev/null",
                timeout=15,
            )
            if "user_login" in output:
                return self._parse_wpcli(output)

        # Fallback: find wp-config.php and query DB directly
        return self._try_db_query(proxy, machine)

    def _parse_wpcli(self, output: str) -> list[ServiceAccount]:
        accounts = []
        for line in output.strip().split("\n"):
            if line.startswith("user_login") or not line.strip():
                continue
            parts = line.split(",")
            if len(parts) >= 3:
                accounts.append(ServiceAccount(
                    "WordPress",
                    parts[0].strip(),
                    f"email={parts[1].strip()}, role={parts[2].strip()}",
                ))
        return accounts

    def _try_db_query(self, proxy: KaliProxy,
                      machine: Machine) -> list[ServiceAccount]:
        # Read wp-config.php to find DB credentials
        config = proxy.exec_command(
            machine,
            "grep -E \"DB_(NAME|USER|PASSWORD|HOST)\" "
            "/var/www/html/wp-config.php 2>/dev/null",
            timeout=10,
        )
        db_name = self._extract_define(config, "DB_NAME") or "wordpress"
        db_user = self._extract_define(config, "DB_USER") or "root"
        db_pass = self._extract_define(config, "DB_PASSWORD") or machine.password
        db_host = self._extract_define(config, "DB_HOST") or "localhost"

        # Find table prefix
        prefix_out = proxy.exec_command(
            machine,
            "grep table_prefix /var/www/html/wp-config.php 2>/dev/null",
            timeout=10,
        )
        prefix = "wp_"
        prefix_match = re.search(r"table_prefix\s*=\s*['\"]([^'\"]+)['\"]",
                                 prefix_out)
        if prefix_match:
            prefix = prefix_match.group(1)

        safe_pass = db_pass.replace("'", "'\\''")
        cmd = (
            f"mysql -u {db_user} -p'{safe_pass}' -h {db_host} {db_name} "
            f"-e 'SELECT user_login, user_email FROM {prefix}users;' 2>/dev/null"
        )
        output = proxy.exec_command(machine, cmd, timeout=15)

        accounts = []
        for line in output.strip().split("\n"):
            if line.startswith("user_login") or not line.strip():
                continue
            parts = line.split("\t")
            if len(parts) >= 2:
                accounts.append(ServiceAccount(
                    "WordPress",
                    parts[0].strip(),
                    f"email={parts[1].strip()}",
                ))
        return accounts

    @staticmethod
    def _extract_define(config_output: str, name: str) -> str:
        match = re.search(
            rf"define\s*\(\s*['\"]" + name + r"['\"]\s*,\s*['\"]([^'\"]*)['\"]",
            config_output,
        )
        return match.group(1) if match else ""
