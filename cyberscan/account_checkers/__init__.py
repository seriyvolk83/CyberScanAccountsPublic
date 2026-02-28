from __future__ import annotations

from .base_checker import AccountChecker
from .linux_accounts import LinuxAccountChecker
from .mysql_accounts import MySQLAccountChecker
from .wordpress_accounts import WordPressAccountChecker
from .ad_accounts import ADAccountChecker
from .windows_accounts import WindowsAccountChecker
from .gitlab_accounts import GitlabAccountChecker
from .mail_accounts import MailAccountChecker
from .elasticsearch_accounts import ElasticsearchAccountChecker
from .panos_accounts import PANOSAccountChecker
from .magento_accounts import MagentoAccountChecker
from .zammad_accounts import ZammadAccountChecker
from .orangehrm_accounts import OrangeHRMAccountChecker
from .squid_accounts import SquidAccountChecker
from .dns_accounts import DNSAccountChecker


def get_all_checkers() -> list[AccountChecker]:
    """Return instances of all service-specific account checkers."""
    return [
        MySQLAccountChecker(),
        WordPressAccountChecker(),
        ADAccountChecker(),
        GitlabAccountChecker(),
        MailAccountChecker(),
        ElasticsearchAccountChecker(),
        PANOSAccountChecker(),
        MagentoAccountChecker(),
        ZammadAccountChecker(),
        OrangeHRMAccountChecker(),
        SquidAccountChecker(),
        DNSAccountChecker(),
    ]


def get_os_checker(is_linux: bool) -> AccountChecker:
    """Return the appropriate OS-level account checker."""
    if is_linux:
        return LinuxAccountChecker()
    return WindowsAccountChecker()
