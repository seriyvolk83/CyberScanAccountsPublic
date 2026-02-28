from __future__ import annotations

from abc import ABC, abstractmethod
from ..models import Machine, DiscoveredService, ServiceAccount
from ..connection.kali_proxy import KaliProxy


class AccountChecker(ABC):
    """Base class for service-specific account checkers."""

    service_name: str = ""

    @abstractmethod
    def check_accounts(self, proxy: KaliProxy,
                       machine: Machine) -> list[ServiceAccount]:
        ...

    def applies_to(self, service: DiscoveredService) -> bool:
        return self.service_name.lower() in service.service_name.lower()
