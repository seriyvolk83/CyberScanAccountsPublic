from __future__ import annotations

import logging
import re
from ..models import Machine, DiscoveredService
from ..connection.kali_proxy import RemoteProxy as KaliProxy
from .service_matchers import match_service, is_service_expected
from .web_fingerprint import fingerprint_http

log = logging.getLogger(__name__)

# Ports / service names that should trigger HTTP fingerprinting
_HTTP_PORTS = {80, 443, 8080, 8443, 3000}
_HTTP_SERVICE_NAMES = {"HTTP", "HTTPS", "HTTP-Proxy", "HTTPS-Alt"}


class PortScanner:
    """Discovers running services on target machines."""

    def scan(self, proxy: KaliProxy, machine: Machine) -> list[DiscoveredService]:
        """Auto-detect scan method based on OS and try with fallbacks."""
        services = []

        if machine.os_type.is_linux:
            try:
                services = self._scan_linux_ss(proxy, machine)
            except Exception as e:
                log.warning("ss/netstat failed on %s: %s", machine.name, e)

        elif machine.os_type.is_windows:
            try:
                services = self._scan_windows(proxy, machine)
            except Exception as e:
                log.warning("Windows scan failed on %s: %s", machine.name, e)

        # Fallback or supplement with nmap from Kali
        if not services:
            try:
                services = self._scan_nmap(proxy, machine)
            except Exception as e:
                log.error("nmap scan failed on %s: %s", machine.name, e)

        # HTTP fingerprinting: refine generic HTTP/HTTPS to the actual web app
        for svc in services:
            if svc.port in _HTTP_PORTS or svc.service_name in _HTTP_SERVICE_NAMES:
                try:
                    detected = fingerprint_http(proxy, machine.ip, svc.port)
                    if detected:
                        svc.service_name = detected
                except Exception as e:
                    log.debug("Fingerprint error for %s:%d: %s",
                              machine.ip, svc.port, e)

        # Mark expected/unexpected
        for svc in services:
            svc.is_expected = is_service_expected(
                svc.service_name, machine.expected_services
            )

        return services

    def _scan_linux_ss(self, proxy: KaliProxy, machine: Machine) -> list[DiscoveredService]:
        """Use ss -tlnp (or netstat -tlnp) on a Linux target."""
        output = proxy.exec_command(
            machine,
            "ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null",
            timeout=15,
        )
        return self._parse_ss_output(output)

    def _scan_windows(self, proxy: KaliProxy, machine: Machine) -> list[DiscoveredService]:
        """Use netstat on Windows via crackmapexec."""
        output = proxy.exec_command(machine, "netstat -an", timeout=20)
        return self._parse_windows_netstat(output)

    def _scan_nmap(self, proxy: KaliProxy, machine: Machine) -> list[DiscoveredService]:
        """Run nmap from Kali."""
        output = proxy.nmap_scan(machine.ip, timeout=120)
        return self._parse_nmap_output(output)

    def _parse_ss_output(self, output: str) -> list[DiscoveredService]:
        """Parse ss -tlnp or netstat -tlnp output."""
        services = []
        seen_ports = set()

        for line in output.strip().split("\n"):
            line = line.strip()
            if not line or line.startswith("State") or line.startswith("Proto"):
                continue

            # ss format: LISTEN 0 128 *:22 *:* users:(("sshd",pid=...))
            # netstat format: tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN 1234/sshd
            port = 0
            process = ""

            # Try to extract port
            port_match = re.search(r"[:\s](\d+)\s", line)
            if port_match:
                port = int(port_match.group(1))
            else:
                # Try alternative: *:port or 0.0.0.0:port
                port_match = re.search(r"[:.](\d+)\s", line)
                if port_match:
                    port = int(port_match.group(1))

            if port == 0 or port in seen_ports:
                continue

            # Try to extract process name
            # ss: users:(("sshd",pid=1234,fd=3))
            proc_match = re.search(r'users:\(\("([^"]+)"', line)
            if proc_match:
                process = proc_match.group(1)
            else:
                # netstat: 1234/sshd
                proc_match = re.search(r"\d+/(\S+)", line)
                if proc_match:
                    process = proc_match.group(1)

            if "LISTEN" not in line.upper() and "UNCONN" not in line.upper():
                # For ss, check state column
                if not any(s in line for s in ["LISTEN", "UNCONN", "*:*"]):
                    continue

            seen_ports.add(port)
            service_name = match_service(port, process)
            services.append(DiscoveredService(
                port=port,
                protocol="tcp",
                process_name=process,
                service_name=service_name,
                raw_info=line[:120],
            ))

        return services

    def _parse_windows_netstat(self, output: str) -> list[DiscoveredService]:
        """Parse Windows netstat -an output."""
        services = []
        seen_ports = set()

        for line in output.strip().split("\n"):
            line = line.strip()
            if "LISTENING" not in line:
                continue

            # TCP 0.0.0.0:135 0.0.0.0:0 LISTENING
            match = re.search(r"TCP\s+\S+:(\d+)\s+", line)
            if not match:
                continue

            port = int(match.group(1))
            if port in seen_ports:
                continue
            seen_ports.add(port)

            service_name = match_service(port, "")
            services.append(DiscoveredService(
                port=port,
                protocol="tcp",
                process_name="",
                service_name=service_name,
                raw_info=line[:120],
            ))

        return services

    def _parse_nmap_output(self, output: str) -> list[DiscoveredService]:
        """Parse nmap -sV output."""
        services = []
        seen_ports = set()

        for line in output.strip().split("\n"):
            line = line.strip()
            # nmap: 22/tcp open ssh OpenSSH 7.4 (protocol 2.0)
            match = re.match(r"(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)", line)
            if not match:
                continue

            port = int(match.group(1))
            protocol = match.group(2)
            nmap_service = match.group(3)
            version_info = match.group(4).strip()

            if port in seen_ports:
                continue
            seen_ports.add(port)

            service_name = match_service(port, nmap_service)
            services.append(DiscoveredService(
                port=port,
                protocol=protocol,
                process_name=nmap_service,
                service_name=service_name,
                raw_info=version_info[:120],
            ))

        return services
