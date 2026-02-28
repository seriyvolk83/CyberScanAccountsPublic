from __future__ import annotations

import logging
from .base_checker import AccountChecker
from ..models import Machine, ServiceAccount
from ..connection.kali_proxy import KaliProxy

log = logging.getLogger(__name__)


class MailAccountChecker(AccountChecker):
    service_name = "Mail"

    def applies_to(self, service):
        return service.service_name in ("Postfix", "Dovecot")

    def check_accounts(self, proxy: KaliProxy,
                       machine: Machine) -> list[ServiceAccount]:
        accounts = []

        # Check Dovecot users
        dovecot_out = proxy.exec_command(
            machine,
            "doveadm user '*' 2>/dev/null || "
            "cat /etc/dovecot/users 2>/dev/null || "
            "ls /home/vmail/ 2>/dev/null",
            timeout=15,
        )
        for line in dovecot_out.strip().split("\n"):
            line = line.strip()
            if line and not line.startswith("#"):
                username = line.split(":")[0].split("@")[0].strip()
                if username:
                    accounts.append(ServiceAccount(
                        "Dovecot/Mail",
                        username if "@" not in line else line.split(":")[0].strip(),
                    ))

        # Check Postfix virtual aliases
        postfix_out = proxy.exec_command(
            machine,
            "postconf -h virtual_mailbox_maps 2>/dev/null",
            timeout=10,
        )
        if "hash:" in postfix_out or "mysql:" in postfix_out:
            # Try to list virtual mailboxes
            alias_out = proxy.exec_command(
                machine,
                "postmap -s hash:/etc/postfix/vmailbox 2>/dev/null || "
                "cat /etc/postfix/vmailbox 2>/dev/null",
                timeout=10,
            )
            for line in alias_out.strip().split("\n"):
                line = line.strip()
                if line and not line.startswith("#") and "@" in line:
                    email = line.split()[0].strip()
                    accounts.append(ServiceAccount(
                        "Postfix Virtual",
                        email,
                    ))

        # Also check Roundcube users if this is the mail server
        roundcube_out = proxy.exec_command(
            machine,
            "mysql -u root -p'Ldil-22!' roundcubemail "
            "-e 'SELECT username FROM users;' 2>/dev/null",
            timeout=15,
        )
        for line in roundcube_out.strip().split("\n"):
            line = line.strip()
            if line and line != "username":
                accounts.append(ServiceAccount("Roundcube", line))

        return accounts
