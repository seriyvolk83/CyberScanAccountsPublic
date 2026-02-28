from __future__ import annotations
import logging
import json
import re
from .base_checker import AccountChecker
from ..models import Machine, ServiceAccount
from ..connection.kali_proxy import KaliProxy

log = logging.getLogger(__name__)


class GitlabAccountChecker(AccountChecker):
    service_name = "Gitlab"

    def check_accounts(self, proxy: KaliProxy,
                       machine: Machine) -> list[ServiceAccount]:
        accounts: list[ServiceAccount] = []
        errors: list[str] = []

        # 1. Parse the login page to detect auth methods from the UI
        try:
            accounts.extend(self._analyse_login_page(proxy, machine))
        except Exception as e:
            errors.append(f"Login page analysis: {e}")
            log.debug("Login page analysis failed for %s: %s",
                       machine.name, e)

        # 2. Enumerate users via gitlab-psql (most reliable)
        try:
            accounts.extend(self._try_gitlab_psql(proxy, machine))
        except Exception as e:
            errors.append(f"gitlab-psql: {e}")
            log.debug("gitlab-psql failed for %s: %s", machine.name, e)

        # 3. Fallback: gitlab-rails runner (slower, may timeout)
        user_accounts = [a for a in accounts
                         if not a.username.startswith("(")]
        if not user_accounts:
            try:
                accounts.extend(self._try_rails_runner(proxy, machine))
            except Exception as e:
                errors.append(f"gitlab-rails runner: {e}")
                log.debug("gitlab-rails runner failed for %s: %s",
                           machine.name, e)

        # 4. Fallback: GitLab API with OAuth token
        user_accounts = [a for a in accounts
                         if not a.username.startswith("(")]
        if not user_accounts:
            try:
                accounts.extend(self._try_api(proxy, machine))
            except Exception as e:
                errors.append(f"GitLab API: {e}")
                log.debug("GitLab API failed for %s: %s", machine.name, e)

        # 5. Read GitLab configuration for auth settings and suggestions
        try:
            accounts.extend(self._analyse_config(proxy, machine))
        except Exception as e:
            errors.append(f"Config analysis: {e}")
            log.debug("Config analysis failed for %s: %s", machine.name, e)

        # Append any collection errors as informational entries
        if errors:
            accounts.append(ServiceAccount(
                "GitLab", "(errors)",
                "; ".join(errors),
            ))

        return accounts

    # ------------------------------------------------------------------
    # Login page analysis (parse HTML for auth tabs)
    # ------------------------------------------------------------------

    def _analyse_login_page(self, proxy: KaliProxy,
                            machine: Machine) -> list[ServiceAccount]:
        """Fetch the GitLab sign-in page and detect auth methods from HTML."""
        accounts = []

        html = proxy.exec_command(
            machine,
            f"curl -skL --connect-timeout 5 --max-time 10 "
            f"'https://{machine.ip}/users/sign_in' 2>/dev/null "
            f"| head -c 16384",
            timeout=15,
        )

        if not html.strip():
            return accounts

        # Detect auth tabs from the sign-in page
        auth_tabs = []
        if 'href="#ldap' in html or 'ldap_tab' in html:
            auth_tabs.append("LDAP")
        if 'href="#login-pane"' in html or 'standard_tab' in html:
            auth_tabs.append("Standard (local DB)")
        if 'href="#register-pane"' in html or 'register_tab' in html:
            auth_tabs.append("Register")

        # Extract LDAP provider name (e.g. "ldapmain")
        ldap_provider = ""
        ldap_match = re.search(
            r'action="/users/auth/([^/"]+)/callback"', html)
        if ldap_match:
            ldap_provider = ldap_match.group(1)

        # Check which tab is active (default login method)
        active_tab = ""
        active_match = re.search(
            r'class="nav-link active"[^>]*href="#([^"]+)"', html)
        if active_match:
            active_tab = active_match.group(1)

        # Detect GitLab edition
        edition = ""
        if "GitLab Enterprise Edition" in html:
            edition = "Enterprise Edition (EE)"
        elif "GitLab Community Edition" in html:
            edition = "Community Edition (CE)"

        if edition:
            accounts.append(ServiceAccount(
                "GitLab", "(edition)", edition,
            ))

        if auth_tabs:
            active_label = ""
            if "ldap" in active_tab:
                active_label = f" (default: LDAP via '{ldap_provider}')"
            elif active_tab == "login-pane":
                active_label = " (default: Standard)"

            accounts.append(ServiceAccount(
                "GitLab", "(auth methods)",
                f"Login page shows tabs: {', '.join(auth_tabs)}"
                f"{active_label}",
            ))

        # SECURITY: Register tab means public signup is enabled
        if "Register" in auth_tabs:
            accounts.append(ServiceAccount(
                "GitLab", "(signup WARNING)",
                "Public registration is ENABLED — anyone can create an "
                "account on this GitLab instance. "
                "Suggestion: disable via Admin > Settings > Sign-up "
                "restrictions, or set "
                "gitlab_rails['gitlab_signup_enabled'] = false "
                "in /etc/gitlab/gitlab.rb and run gitlab-ctl reconfigure.",
            ))

        # SECURITY: LDAP active — check for LDAP-specific concerns
        if "LDAP" in auth_tabs:
            # Check if the form label says "LDAP Username" (plain LDAP)
            if 'LDAP Username' in html:
                accounts.append(ServiceAccount(
                    "GitLab", "(auth: LDAP)",
                    f"LDAP is primary auth (provider: '{ldap_provider}'). "
                    "Suggestion: verify LDAP uses LDAPS (port 636) or "
                    "StartTLS for encrypted connection. Check bind DN "
                    "has read-only access. Consider restricting login "
                    "to specific LDAP groups via "
                    "gitlab_rails['ldap_servers'] group_base setting.",
                ))

        return accounts

    # ------------------------------------------------------------------
    # User enumeration: gitlab-psql (most reliable)
    # ------------------------------------------------------------------

    def _try_gitlab_psql(self, proxy: KaliProxy,
                         machine: Machine) -> list[ServiceAccount]:
        """Query GitLab's PostgreSQL database directly for user list."""
        output = proxy.exec_command(
            machine,
            "gitlab-psql -d gitlabhq_production -t -A -c "
            "\"SELECT username, email, admin, state FROM users "
            "ORDER BY id;\" 2>/dev/null",
            timeout=15,
        )

        accounts = []
        for line in output.strip().split("\n"):
            parts = line.split("|")
            if len(parts) >= 4:
                username = parts[0].strip()
                email = parts[1].strip()
                admin = parts[2].strip()
                state = parts[3].strip()
                if username:
                    admin_label = "admin" if admin == "t" else "user"
                    accounts.append(ServiceAccount(
                        "GitLab",
                        username,
                        f"email={email}, role={admin_label}, state={state}",
                    ))
        return accounts

    # ------------------------------------------------------------------
    # User enumeration: gitlab-rails runner (fallback, slower)
    # ------------------------------------------------------------------

    def _try_rails_runner(self, proxy: KaliProxy,
                          machine: Machine) -> list[ServiceAccount]:
        """Extract users via gitlab-rails runner."""
        # Use full path and a simpler Ruby script to avoid escaping issues
        output = proxy.exec_command(
            machine,
            "/opt/gitlab/bin/gitlab-rails runner "
            "'User.all.each{|u| puts [u.username,u.email,u.admin?,u.state]"
            ".join(\"|\")}'  2>/dev/null",
            timeout=60,
        )

        accounts = []
        for line in output.strip().split("\n"):
            if "|" not in line:
                continue
            parts = line.split("|")
            if len(parts) >= 4:
                username = parts[0].strip()
                if username:
                    accounts.append(ServiceAccount(
                        "GitLab",
                        username,
                        f"email={parts[1].strip()}, "
                        f"admin={parts[2].strip()}, "
                        f"state={parts[3].strip()}",
                    ))
        return accounts

    # ------------------------------------------------------------------
    # User enumeration: GitLab API with OAuth token
    # ------------------------------------------------------------------

    def _try_api(self, proxy: KaliProxy,
                 machine: Machine) -> list[ServiceAccount]:
        """Try GitLab API: first get OAuth token, then list users."""
        accounts = []

        if not machine.app_username or not machine.app_password:
            return accounts

        safe_user = machine.app_username.replace("'", "'\\''")
        safe_pass = machine.app_password.replace("'", "'\\''")

        token_cmd = (
            f"curl -sk --data 'grant_type=password"
            f"&username={safe_user}&password={safe_pass}' "
            f"'https://{machine.ip}/oauth/token' 2>/dev/null"
        )
        token_out = proxy.exec_curl(token_cmd, timeout=15)
        try:
            token_data = json.loads(token_out)
            access_token = token_data.get("access_token", "")
        except (json.JSONDecodeError, KeyError):
            access_token = ""

        if access_token:
            users_cmd = (
                f"curl -sk -H 'Authorization: Bearer {access_token}' "
                f"'https://{machine.ip}/api/v4/users?per_page=100' "
                f"2>/dev/null"
            )
            users_out = proxy.exec_curl(users_cmd, timeout=15)
            try:
                users = json.loads(users_out)
                if isinstance(users, list):
                    for u in users:
                        accounts.append(ServiceAccount(
                            "GitLab",
                            u.get("username", ""),
                            f"email={u.get('email', '')}, "
                            f"admin={u.get('is_admin', False)}, "
                            f"state={u.get('state', '')}",
                        ))
            except (json.JSONDecodeError, TypeError):
                log.warning("Failed to parse GitLab API response for %s",
                            machine.name)

        return accounts

    # ------------------------------------------------------------------
    # Configuration file analysis
    # ------------------------------------------------------------------

    def _analyse_config(self, proxy: KaliProxy,
                        machine: Machine) -> list[ServiceAccount]:
        """Read GitLab configuration and report auth/security settings."""
        accounts = []

        # Read the full gitlab.rb including comments — we need to check
        # which lines are uncommented (active) vs commented (defaults)
        # Use grep for specific active settings rather than reading 2000+ lines
        active_config = proxy.exec_command(
            machine,
            "grep -nE '^[^#]' /etc/gitlab/gitlab.rb 2>/dev/null "
            "| head -200",
            timeout=15,
        )

        # Also grep for key LDAP settings (may be in uncommented blocks)
        ldap_config = proxy.exec_command(
            machine,
            "grep -A5 -E \"(ldap_enabled|ldap_servers|'host'|'base'|"
            "'port'|'bind_dn'|'encryption')\" "
            "/etc/gitlab/gitlab.rb 2>/dev/null "
            "| grep -v '^#' | grep -v '^--$' | head -50",
            timeout=15,
        )

        # Check external_url
        external_url = proxy.exec_command(
            machine,
            "grep -E '^external_url' /etc/gitlab/gitlab.rb 2>/dev/null",
            timeout=10,
        )

        config = active_config + "\n" + ldap_config

        if not config.strip() and not external_url.strip():
            accounts.append(ServiceAccount(
                "GitLab", "(config)",
                "All settings in /etc/gitlab/gitlab.rb are defaults "
                "(commented out). Using GitLab defaults. "
                "Suggestion: review and explicitly set security-critical "
                "settings (LDAP encryption, signup, password policy).",
            ))
            return accounts

        # External URL check
        if external_url.strip():
            url_line = external_url.strip().split("\n")[0]
            if "http://" in url_line and "https://" not in url_line:
                accounts.append(ServiceAccount(
                    "GitLab", "(external_url)",
                    f"WARNING: {url_line.strip()} — uses HTTP, not HTTPS. "
                    "Credentials and session tokens transmitted in "
                    "cleartext. Suggestion: change to https:// and "
                    "configure SSL certificate.",
                ))
            else:
                url_match = re.search(r"['\"]([^'\"]+)['\"]", url_line)
                if url_match:
                    accounts.append(ServiceAccount(
                        "GitLab", "(external_url)",
                        f"External URL: {url_match.group(1)}",
                    ))

        # LDAP configuration details
        if ldap_config.strip():
            ldap_info = self._extract_ldap_config(ldap_config)
            if ldap_info:
                accounts.append(ServiceAccount(
                    "GitLab", "(LDAP config)",
                    ldap_info,
                ))

        # Check signup setting in active config
        signup_note = self._check_signup(config)
        if signup_note:
            accounts.append(ServiceAccount(
                "GitLab", "(signup config)", signup_note,
            ))

        # Check Grafana settings (often bundled with Omnibus GitLab)
        grafana_check = proxy.exec_command(
            machine,
            "grep -E '^[^#].*(grafana.*admin_password|"
            "grafana.*allow_user_sign_up)' "
            "/etc/gitlab/gitlab.rb 2>/dev/null",
            timeout=10,
        )
        if grafana_check.strip():
            for line in grafana_check.strip().split("\n"):
                if "admin_password" in line:
                    if "'admin'" in line or '"admin"' in line:
                        accounts.append(ServiceAccount(
                            "GitLab (Grafana)", "(grafana WARNING)",
                            "Grafana admin password is set to 'admin' "
                            "(default). Suggestion: change immediately "
                            "via grafana['admin_password'] in gitlab.rb.",
                        ))
                if "allow_user_sign_up" in line and "true" in line.lower():
                    accounts.append(ServiceAccount(
                        "GitLab (Grafana)", "(grafana signup)",
                        "Grafana user sign-up is enabled. "
                        "Suggestion: disable via "
                        "grafana['allow_user_sign_up'] = false.",
                    ))

        return accounts

    @staticmethod
    def _extract_ldap_config(config: str) -> str:
        """Extract LDAP server details from config lines."""
        info_parts = []
        for line in config.split("\n"):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            # Host
            host_match = re.search(
                r"['\"]host['\"]\s*(?:=>|:)\s*['\"]([^'\"]+)", stripped)
            if host_match:
                info_parts.append(f"host={host_match.group(1)}")

            # Base DN
            base_match = re.search(
                r"['\"]base['\"]\s*(?:=>|:)\s*['\"]([^'\"]+)", stripped)
            if base_match:
                info_parts.append(f"base={base_match.group(1)}")

            # Port
            port_match = re.search(
                r"['\"]port['\"]\s*(?:=>|:)\s*(\d+)", stripped)
            if port_match:
                port = port_match.group(1)
                info_parts.append(f"port={port}")
                if port == "389":
                    info_parts.append(
                        "WARNING: plain LDAP (port 389) — use 636/LDAPS "
                        "or StartTLS for encrypted connection")

            # Encryption method
            enc_match = re.search(
                r"['\"]encryption['\"]\s*(?:=>|:)\s*['\"]([^'\"]+)",
                stripped)
            if enc_match:
                enc = enc_match.group(1)
                info_parts.append(f"encryption={enc}")
                if enc == "plain":
                    info_parts.append(
                        "WARNING: LDAP encryption set to 'plain' — "
                        "credentials sent unencrypted")

            # Bind DN
            bind_match = re.search(
                r"['\"]bind_dn['\"]\s*(?:=>|:)\s*['\"]([^'\"]+)", stripped)
            if bind_match:
                info_parts.append(f"bind_dn={bind_match.group(1)}")

        if not info_parts:
            return ""
        return "LDAP config: " + ", ".join(info_parts)

    @staticmethod
    def _check_signup(config: str) -> str:
        """Check if public signup is enabled in config."""
        for line in config.split("\n"):
            if "signup_enabled" in line.lower() and not line.strip().startswith("#"):
                if "true" in line.lower():
                    return (
                        "WARNING: gitlab_signup_enabled = true in config. "
                        "Suggestion: set to false to prevent unauthorized "
                        "account creation."
                    )
                elif "false" in line.lower():
                    return "Signup disabled in config — good."
        return ""
