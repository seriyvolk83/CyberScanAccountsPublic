from __future__ import annotations

import logging
import re
from .base_checker import AccountChecker
from ..models import Machine, ServiceAccount
from ..connection.kali_proxy import KaliProxy

log = logging.getLogger(__name__)


class SquidAccountChecker(AccountChecker):
    service_name = "Squid"

    def check_accounts(self, proxy: KaliProxy,
                       machine: Machine) -> list[ServiceAccount]:
        accounts = []

        # Read Squid config (strip comments/blanks for analysis)
        config = proxy.exec_command(
            machine,
            "grep -v '^#' /etc/squid/squid.conf 2>/dev/null | "
            "grep -v '^$' 2>/dev/null",
            timeout=10,
        )
        if not config.strip():
            config = proxy.exec_command(
                machine,
                "grep -v '^#' /etc/squid3/squid.conf 2>/dev/null | "
                "grep -v '^$' 2>/dev/null",
                timeout=10,
            )

        if not config.strip():
            accounts.append(ServiceAccount(
                "Squid Proxy", "(config)",
                "Could not read squid.conf — check permissions",
            ))
            return accounts

        auth_method = self._detect_auth_method(config)

        if auth_method == "basic_ncsa":
            accounts.extend(self._read_htpasswd(proxy, machine, config))
            accounts.append(ServiceAccount(
                "Squid Proxy", "(auth: htpasswd)",
                "Basic auth with local password file. "
                "Suggestion: consider upgrading to LDAP or "
                "Kerberos auth for centralised management.",
            ))

        elif auth_method == "basic_ldap":
            ldap_info = self._extract_ldap_info(config)
            accounts.append(ServiceAccount(
                "Squid Proxy", "(auth: LDAP)",
                f"Basic auth with LDAP backend ({ldap_info}). "
                "Users managed in the directory. "
                "Suggestion: verify LDAP bind DN has minimal privileges "
                "and use LDAPS (port 636) for encrypted bind.",
            ))

        elif auth_method == "negotiate":
            accounts.append(ServiceAccount(
                "Squid Proxy", "(auth: Kerberos)",
                "Negotiate/Kerberos SSO authentication. "
                "Suggestion: verify keytab permissions and "
                "that SPN is correctly registered in AD.",
            ))

        elif auth_method == "none":
            accounts.append(ServiceAccount(
                "Squid Proxy", "(NO AUTH)",
                "WARNING: No authentication configured — open proxy. "
                "Suggestion: enable authentication (basic/LDAP/Kerberos) "
                "or restrict access to specific IP ranges via ACLs.",
            ))

        else:
            accounts.append(ServiceAccount(
                "Squid Proxy", f"(auth: {auth_method})",
                f"Authentication scheme '{auth_method}' detected. "
                "Review squid.conf manually for details.",
            ))

        # ACL analysis
        acl_notes = self._analyse_acls(config)
        if acl_notes:
            accounts.append(ServiceAccount(
                "Squid Proxy", "(ACL analysis)", acl_notes,
            ))

        return accounts

    @staticmethod
    def _detect_auth_method(config: str) -> str:
        """Detect the authentication method from squid.conf."""
        auth_lines = [
            line.strip() for line in config.split("\n")
            if line.strip().startswith("auth_param")
        ]

        if not auth_lines:
            return "none"

        combined = " ".join(auth_lines).lower()

        if "ncsa_auth" in combined or "basic_ncsa_auth" in combined:
            return "basic_ncsa"
        if "basic_ldap_auth" in combined or "ldap" in combined:
            return "basic_ldap"
        if "negotiate" in combined or "kerberos" in combined:
            return "negotiate"
        if "digest" in combined:
            return "digest"
        if "ntlm" in combined:
            return "ntlm"

        match = re.search(r"auth_param\s+(\S+)", auth_lines[0])
        return match.group(1) if match else "unknown"

    def _read_htpasswd(self, proxy: KaliProxy, machine: Machine,
                       config: str) -> list[ServiceAccount]:
        """Find and read the htpasswd file referenced in the config."""
        accounts = []
        passwd_path = None
        for line in config.split("\n"):
            if "ncsa_auth" in line.lower():
                parts = line.strip().split()
                if parts:
                    candidate = parts[-1]
                    if candidate.startswith("/"):
                        passwd_path = candidate

        paths_to_try = []
        if passwd_path:
            paths_to_try.append(passwd_path)
        paths_to_try.extend([
            "/etc/squid/passwd",
            "/etc/squid/squid_passwd",
            "/etc/squid/htpasswd",
            "/etc/squid/passwords",
        ])

        cat_cmd = " || ".join(
            f"cat {p} 2>/dev/null" for p in paths_to_try
        )
        passwd_out = proxy.exec_command(machine, cat_cmd, timeout=10)

        for line in passwd_out.strip().split("\n"):
            line = line.strip()
            if line and ":" in line:
                username = line.split(":")[0]
                accounts.append(ServiceAccount(
                    "Squid Proxy", username, "auth=basic (htpasswd)"))

        return accounts

    @staticmethod
    def _extract_ldap_info(config: str) -> str:
        """Extract LDAP server and base DN from config."""
        info_parts = []
        for line in config.split("\n"):
            low = line.strip().lower()
            if "ldap" in low and "auth_param" in low:
                host_match = re.search(r'-h\s+(\S+)', line)
                base_match = (re.search(r'-b\s+"([^"]+)"', line) or
                              re.search(r'-b\s+(\S+)', line))
                if host_match:
                    info_parts.append(f"server={host_match.group(1)}")
                if base_match:
                    info_parts.append(f"base_dn={base_match.group(1)}")
        return ", ".join(info_parts) if info_parts else "LDAP details not parsed"

    @staticmethod
    def _analyse_acls(config: str) -> str:
        """Summarise key ACL rules."""
        notes = []
        has_allow_all = False
        has_localnet = False
        has_auth_acl = False

        for line in config.split("\n"):
            stripped = line.strip().lower()
            if stripped.startswith("http_access"):
                if "allow all" in stripped:
                    has_allow_all = True
                if "localnet" in stripped and "allow" in stripped:
                    has_localnet = True
                if "password" in stripped or "auth" in stripped:
                    has_auth_acl = True

        if has_allow_all:
            notes.append(
                "WARNING: 'http_access allow all' found — "
                "proxy allows unauthenticated access from any source. "
                "Suggestion: remove this rule and require authentication."
            )
        elif has_localnet and not has_auth_acl:
            notes.append(
                "Access restricted to localnet ACL without auth requirement. "
                "Suggestion: add authentication even for local network users."
            )
        elif has_auth_acl:
            notes.append(
                "Access requires authentication — good. "
                "Verify ACL order to ensure no bypass rules exist."
            )

        return " ".join(notes)
