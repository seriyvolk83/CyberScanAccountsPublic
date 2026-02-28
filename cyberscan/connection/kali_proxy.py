from __future__ import annotations
import logging
from ..models import Machine, OSType
from .ssh_manager import SSHManager, _shell_escape

log = logging.getLogger(__name__)


class RemoteProxy:
    """Routes commands to target machines through a gateway.

    Two modes:
      1. gateway=None  → commands go: Kali → target  (single hop)
      2. gateway=Machine → commands go: Kali → gateway → target  (double hop)

    The gateway is always a Linux machine we can SSH into from Kali.
    """

    def __init__(self, ssh_manager: SSHManager,
                 gateway: Machine | None = None):
        self.ssh = ssh_manager
        self.gateway = gateway

    @property
    def hop_label(self) -> str:
        if self.gateway:
            return f"via {self.gateway.name}({self.gateway.ip})"
        if self.ssh.local:
            return "from local"
        return f"from {self.ssh.host}"

    # ------------------------------------------------------------------
    # Reachability
    # ------------------------------------------------------------------

    def check_ping(self, machine: Machine) -> bool:
        """ICMP ping check — may fail even if the machine is reachable."""
        try:
            if self.gateway:
                result = self.ssh.ping_via_gateway(
                    self.gateway.ip, self.gateway.username, self.gateway.password,
                    machine.ip,
                )
            else:
                result = self.ssh.exec_on_kali(
                    f"ping -c 1 -W 2 {machine.ip} 2>/dev/null"
                )
            return "1 received" in result or "1 packets received" in result
        except Exception:
            return False

    def check_reachable(self, machine: Machine) -> bool:
        """Try an actual connection (SSH / crackmapexec / curl) to confirm
        the machine is reachable, regardless of whether ping works."""
        try:
            if machine.os_type.is_appliance:
                # Appliances (PAN-OS, FireEye) — no bash shell, check HTTPS
                return self._check_appliance_reachable(machine)
            elif machine.os_type.is_linux:
                out = self._exec_linux(machine, "echo __ALIVE__", timeout=10)
                return "__ALIVE__" in out
            elif machine.os_type.is_windows:
                out = self._exec_windows(machine, "echo __ALIVE__", timeout=15)
                return "__ALIVE__" in out
            else:
                # Unknown OS — try SSH first
                out = self._exec_linux(machine, "echo __ALIVE__", timeout=10)
                return "__ALIVE__" in out
        except Exception as exc:
            log.debug("Reachability check failed for %s: %s",
                      machine.name, exc)
            return False

    def _check_appliance_reachable(self, machine: Machine) -> bool:
        """Check appliance reachability via HTTPS curl."""
        cmd = (
            f"curl -sk --connect-timeout 5 -o /dev/null -w '%{{http_code}}' "
            f"'https://{machine.ip}/'"
        )
        if self.gateway:
            out = self.ssh.curl_via_gateway(
                self.gateway.ip, self.gateway.username, self.gateway.password,
                cmd, timeout=10,
            )
        else:
            out = self.ssh.exec_on_kali(cmd, timeout=10)
        # Any HTTP response (200, 302, 403, etc.) means the device is up
        return out.strip().isdigit() and int(out.strip()) > 0

    # ------------------------------------------------------------------
    # Generic command execution on a target
    # ------------------------------------------------------------------

    def exec_command(self, machine: Machine, command: str,
                     timeout: int = 30) -> str:
        if machine.os_type.is_linux:
            return self._exec_linux(machine, command, timeout)
        elif machine.os_type.is_windows:
            return self._exec_windows(machine, command, timeout)
        elif machine.os_type.is_appliance:
            log.warning("exec_command called for appliance %s (%s); "
                        "use exec_panos_api/exec_curl instead",
                        machine.name, machine.os_type.value)
            return ""
        else:
            log.warning("Unknown OS %s for %s, trying SSH",
                        machine.os_type, machine.name)
            return self._exec_linux(machine, command, timeout)

    def _exec_linux(self, machine: Machine, command: str,
                    timeout: int) -> str:
        if self.gateway:
            return self.ssh.exec_via_gateway_linux(
                self.gateway.ip, self.gateway.username, self.gateway.password,
                machine.ip, machine.username, machine.password,
                command, timeout=timeout,
            )
        return self.ssh.exec_on_linux(
            machine.ip, machine.username, machine.password,
            command, timeout=timeout,
        )

    def _exec_windows(self, machine: Machine, command: str,
                      timeout: int) -> str:
        if self.gateway:
            return self.ssh.exec_via_gateway_windows(
                self.gateway.ip, self.gateway.username, self.gateway.password,
                machine.ip, machine.username, machine.password,
                command, timeout=timeout,
            )
        return self.ssh.exec_on_windows(
            machine.ip, machine.username, machine.password,
            command, timeout=timeout,
        )

    # ------------------------------------------------------------------
    # Specialised helpers
    # ------------------------------------------------------------------

    def exec_panos_api(self, machine: Machine, xpath: str,
                       timeout: int = 15) -> str:
        """Query PAN-OS XML API via curl."""
        cmd = (
            f"curl -sk 'https://{machine.ip}/api/?type=config&action=get"
            f"&xpath={xpath}"
            f"&user={machine.username}&password={machine.password}'"
        )
        if self.gateway:
            return self.ssh.curl_via_gateway(
                self.gateway.ip, self.gateway.username, self.gateway.password,
                cmd, timeout=timeout,
            )
        return self.ssh.exec_on_kali(cmd, timeout=timeout)

    def exec_rpcclient(self, machine: Machine, rpc_command: str,
                       timeout: int = 30) -> str:
        """Run rpcclient against a Windows/AD target."""
        if self.gateway:
            return self.ssh.rpcclient_via_gateway(
                self.gateway.ip, self.gateway.username, self.gateway.password,
                machine.ip, machine.username, machine.password,
                rpc_command, timeout=timeout,
            )
        safe_pass = _shell_escape(machine.password)
        cmd = (
            f"rpcclient -U '{_shell_escape(machine.username)}%{safe_pass}' "
            f"{machine.ip} -c '{_shell_escape(rpc_command)}' 2>/dev/null"
        )
        return self.ssh.exec_on_kali(cmd, timeout=timeout)

    def nmap_scan(self, ip: str, timeout: int = 120) -> str:
        """Run nmap against a target."""
        if self.gateway:
            return self.ssh.nmap_via_gateway(
                self.gateway.ip, self.gateway.username, self.gateway.password,
                ip, timeout=timeout,
            )
        return self.ssh.exec_on_kali(
            f"nmap -sT -sV --top-ports 1000 -T4 --open {ip} 2>/dev/null",
            timeout=timeout,
        )

    def exec_curl(self, curl_cmd: str, timeout: int = 15) -> str:
        """Run an arbitrary curl command."""
        if self.gateway:
            return self.ssh.curl_via_gateway(
                self.gateway.ip, self.gateway.username, self.gateway.password,
                curl_cmd, timeout=timeout,
            )
        return self.ssh.exec_on_kali(curl_cmd, timeout=timeout)


class LoggingProxy:
    """Wraps a RemoteProxy and records the full shell command (with SSH
    hops) + output for every operation, so the user can copy-paste and
    reproduce each step."""

    def __init__(self, proxy: RemoteProxy):
        self._proxy = proxy
        self.command_log: list[tuple[str, str]] = []

    # Forward properties
    @property
    def hop_label(self) -> str:
        return self._proxy.hop_label

    @property
    def ssh(self):
        return self._proxy.ssh

    @property
    def gateway(self):
        return self._proxy.gateway

    # ------------------------------------------------------------------
    # Build the full command string the way SSHManager would execute it
    # ------------------------------------------------------------------

    def _full_cmd(self, machine, inner_cmd: str) -> str:
        """Reconstruct the full shell command including SSH/CME wrapping."""
        gw = self._proxy.gateway
        if machine.os_type.is_linux:
            target_wrap = SSHManager._wrap_ssh(
                machine.ip, machine.username, machine.password, inner_cmd,
            )
        elif machine.os_type.is_windows:
            target_wrap = SSHManager._wrap_crackmapexec(
                machine.ip, machine.username, machine.password, inner_cmd,
            )
        else:
            target_wrap = SSHManager._wrap_ssh(
                machine.ip, machine.username, machine.password, inner_cmd,
            )

        if gw:
            # double-hop: base → gateway → target
            return SSHManager._wrap_ssh(
                gw.ip, gw.username, gw.password, target_wrap,
            )
        return target_wrap

    def _full_ping_cmd(self, machine) -> str:
        ping = f"ping -c 1 -W 2 {machine.ip} 2>/dev/null"
        gw = self._proxy.gateway
        if gw:
            return SSHManager._wrap_ssh(
                gw.ip, gw.username, gw.password, ping,
            )
        return ping

    def _full_nmap_cmd(self, ip: str) -> str:
        nmap = f"nmap -sT -sV --top-ports 1000 -T4 --open {ip} 2>/dev/null"
        gw = self._proxy.gateway
        if gw:
            return SSHManager._wrap_ssh(
                gw.ip, gw.username, gw.password, nmap,
            )
        return nmap

    def _full_curl_cmd(self, curl_cmd: str) -> str:
        gw = self._proxy.gateway
        if gw:
            return SSHManager._wrap_ssh(
                gw.ip, gw.username, gw.password, curl_cmd,
            )
        return curl_cmd

    def _full_rpcclient_cmd(self, machine, rpc_command: str) -> str:
        safe_pass = _shell_escape(machine.password)
        rpc = (
            f"rpcclient -U '{_shell_escape(machine.username)}%{safe_pass}' "
            f"{machine.ip} -c '{_shell_escape(rpc_command)}' 2>/dev/null"
        )
        gw = self._proxy.gateway
        if gw:
            return SSHManager._wrap_ssh(
                gw.ip, gw.username, gw.password, rpc,
            )
        return rpc

    # ------------------------------------------------------------------
    # Wrapped methods
    # ------------------------------------------------------------------

    def check_ping(self, machine) -> bool:
        cmd = self._full_ping_cmd(machine)
        result = self._proxy.check_ping(machine)
        self.command_log.append((cmd, "1 packets received" if result else "(no response)"))
        return result

    def check_reachable(self, machine) -> bool:
        """Run the reachable check — SSH for Linux/Windows, HTTPS for appliances."""
        if machine.os_type.is_appliance:
            return self._check_appliance_reachable(machine)
        try:
            out = self.exec_command(machine, "echo __ALIVE__", timeout=10)
            return "__ALIVE__" in out
        except Exception as exc:
            cmd = self._full_cmd(machine, "echo __ALIVE__")
            self.command_log.append((cmd, f"(exception: {exc})"))
            return False

    def _check_appliance_reachable(self, machine) -> bool:
        """Check appliance (PAN-OS/FireEye) via HTTPS curl and log the command."""
        curl_cmd = (
            f"curl -sk --connect-timeout 5 -o /dev/null -w '%{{http_code}}' "
            f"'https://{machine.ip}/'"
        )
        cmd = self._full_curl_cmd(curl_cmd)
        try:
            result = self._proxy._check_appliance_reachable(machine)
            self.command_log.append((cmd, "reachable (HTTPS)" if result else "unreachable"))
            return result
        except Exception as exc:
            self.command_log.append((cmd, f"(exception: {exc})"))
            return False

    def exec_command(self, machine, command: str, timeout: int = 30) -> str:
        cmd = self._full_cmd(machine, command)
        out = self._proxy.exec_command(machine, command, timeout)
        self.command_log.append((cmd, out))
        return out

    def exec_panos_api(self, machine, xpath: str, timeout: int = 15) -> str:
        inner = (
            f"curl -sk 'https://{machine.ip}/api/?type=config&action=get"
            f"&xpath={xpath}"
            f"&user={machine.username}&password={machine.password}'"
        )
        cmd = self._full_curl_cmd(inner)
        out = self._proxy.exec_panos_api(machine, xpath, timeout)
        self.command_log.append((cmd, out))
        return out

    def exec_rpcclient(self, machine, rpc_command: str, timeout: int = 30) -> str:
        cmd = self._full_rpcclient_cmd(machine, rpc_command)
        out = self._proxy.exec_rpcclient(machine, rpc_command, timeout)
        self.command_log.append((cmd, out))
        return out

    def nmap_scan(self, ip: str, timeout: int = 120) -> str:
        cmd = self._full_nmap_cmd(ip)
        out = self._proxy.nmap_scan(ip, timeout)
        self.command_log.append((cmd, out))
        return out

    def exec_curl(self, curl_cmd: str, timeout: int = 15) -> str:
        cmd = self._full_curl_cmd(curl_cmd)
        out = self._proxy.exec_curl(curl_cmd, timeout)
        self.command_log.append((cmd, out))
        return out


# Backward-compatible alias
KaliProxy = RemoteProxy
