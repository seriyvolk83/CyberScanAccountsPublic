from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class OSType(Enum):
    CENTOS6 = "CentOS6"
    CENTOS7 = "CentOS7"
    CENTOS8 = "CentOS8"
    WIN2008R2 = "2008R2"
    WIN2012R2 = "2012R2"
    WIN7 = "Windows 7"
    WIN10 = "Windows 10"
    XUBUNTU = "Xubuntu 20.04"
    PANOS = "PANOS"
    FIREEYE = "Fireeye"
    KALI = "Student Kali"
    UNKNOWN = "Unknown"

    @property
    def is_linux(self) -> bool:
        return self in (
            OSType.CENTOS6, OSType.CENTOS7, OSType.CENTOS8,
            OSType.XUBUNTU, OSType.KALI,
        )

    @property
    def is_appliance(self) -> bool:
        """Network/security appliances with no bash shell (web UI only)."""
        return self in (OSType.PANOS, OSType.FIREEYE)

    @property
    def is_windows(self) -> bool:
        return self in (OSType.WIN2008R2, OSType.WIN2012R2, OSType.WIN7, OSType.WIN10)


@dataclass
class Machine:
    name: str
    ip: str
    fqdn: str
    zone: str
    os_type: OSType
    username: str
    password: str
    expected_services: list[str]
    primary_usage: str
    ssh_available: bool = False
    rdp_available: bool = False
    https_available: bool = False
    http_available: bool = False
    app_login_url: str = ""
    app_username: str = ""
    app_password: str = ""


@dataclass
class DiscoveredService:
    port: int
    protocol: str  # tcp / udp
    process_name: str
    service_name: str
    is_expected: bool = False
    raw_info: str = ""


@dataclass
class ServiceAccount:
    service_name: str
    username: str
    extra_info: str = ""


@dataclass
class MachineScanResult:
    machine: Machine
    reachable: bool = False
    ping_ok: bool = False
    connection_method: str = "none"
    discovered_services: list[DiscoveredService] = field(default_factory=list)
    accounts: list[ServiceAccount] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    security_notes: list[str] = field(default_factory=list)
    """Security observations about discovered services."""
    command_log: list[tuple[str, str]] = field(default_factory=list)
    """List of (command, output) pairs executed during the scan."""
