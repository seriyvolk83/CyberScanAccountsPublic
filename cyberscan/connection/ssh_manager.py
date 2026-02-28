from __future__ import annotations
import logging
import re
import subprocess
import paramiko
from ..config import SSH_TIMEOUT, COMMAND_TIMEOUT, DANGEROUS_PATTERNS

log = logging.getLogger(__name__)


def _shell_escape(s: str) -> str:
    """Escape a string for safe use inside single quotes in shell."""
    return s.replace("'", "'\\''")


def _exec_on_client(client: paramiko.SSHClient, command: str,
                    timeout: int, label: str = "") -> str:
    """Run a command on an already-connected Paramiko client."""
    _, stdout, stderr = client.exec_command(command, timeout=timeout)
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    if err:
        log.debug("stderr%s: %s", f" on {label}" if label else "", err[:200])
    if not out.strip() and err.strip():
        return err
    return out


class SSHManager:
    """Manages command execution on a base node and routes commands
    to remote targets, supporting multi-hop routing.

    Two modes:
      - Remote mode (default): Paramiko SSH into a remote base node.
      - Local mode (local=True): the current machine IS the base node;
        commands run via subprocess — no SSH connection needed.

    All hops to targets use Paramiko directly (no sshpass dependency).
    Connections to targets and gateways are cached and reused.
    """

    def __init__(self, host: str = "", user: str = "", password: str = "",
                 *, local: bool = False):
        self.host = host
        self.user = user
        self.password = password
        self.local = local
        self._client: paramiko.SSHClient | None = None
        # Cache: (ip, username) → open SSHClient
        self._hop_cache: dict[tuple[str, str], paramiko.SSHClient] = {}

    # ------------------------------------------------------------------
    # Connection to base node
    # ------------------------------------------------------------------

    def connect(self) -> None:
        if self.local:
            log.info("Local mode — running commands on this machine.")
            return
        self._client = paramiko.SSHClient()
        self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        log.info("Connecting to %s ...", self.host)
        self._client.connect(
            self.host,
            username=self.user,
            password=self.password,
            timeout=SSH_TIMEOUT,
        )
        log.info("Connected to %s successfully.", self.host)

    # ------------------------------------------------------------------
    # Cached Paramiko connections to hop targets
    # ------------------------------------------------------------------

    def _get_cached_client(self, ip: str, username: str, password: str,
                           timeout: int = COMMAND_TIMEOUT,
                           via_client: paramiko.SSHClient | None = None,
                           ) -> paramiko.SSHClient:
        """Return a cached Paramiko client for (ip, username), creating one
        if needed.  If `via_client` is given, tunnel through it."""
        key = (ip, username)
        client = self._hop_cache.get(key)
        if client is not None:
            # Check the connection is still alive
            transport = client.get_transport()
            if transport is not None and transport.is_active():
                return client
            # Dead connection — remove from cache
            log.debug("Stale connection to %s, reconnecting", ip)
            try:
                client.close()
            except Exception:
                pass
            del self._hop_cache[key]

        # Create new connection
        new_client = paramiko.SSHClient()
        new_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        sock = None
        if via_client is not None:
            transport = via_client.get_transport()
            sock = transport.open_channel(
                "direct-tcpip", (ip, 22), ("127.0.0.1", 0),
            )

        new_client.connect(
            ip, username=username, password=password,
            sock=sock,
            timeout=min(timeout, SSH_TIMEOUT),
            allow_agent=False, look_for_keys=False,
        )
        self._hop_cache[key] = new_client
        return new_client

    def _get_target_client(self, ip: str, username: str, password: str,
                           timeout: int = COMMAND_TIMEOUT) -> paramiko.SSHClient:
        """Get a cached client to a target from the base node."""
        if self.local:
            return self._get_cached_client(ip, username, password, timeout)

        if not self._client:
            raise RuntimeError("Not connected. Call connect() first.")
        return self._get_cached_client(
            ip, username, password, timeout, via_client=self._client,
        )

    def _get_gateway_client(self, gw_ip: str, gw_user: str, gw_pass: str,
                            timeout: int = COMMAND_TIMEOUT) -> paramiko.SSHClient:
        """Get a cached Paramiko connection to a gateway."""
        if self.local:
            return self._get_cached_client(gw_ip, gw_user, gw_pass, timeout)

        if not self._client:
            raise RuntimeError("Not connected. Call connect() first.")
        return self._get_cached_client(
            gw_ip, gw_user, gw_pass, timeout, via_client=self._client,
        )

    def close_hop_cache(self) -> None:
        """Close all cached hop connections."""
        for key, client in self._hop_cache.items():
            try:
                client.close()
            except Exception:
                pass
        self._hop_cache.clear()

    # ------------------------------------------------------------------
    # Low-level: run a command on the base node (local or remote)
    # ------------------------------------------------------------------

    def exec_on_kali(self, command: str, timeout: int = COMMAND_TIMEOUT) -> str:
        """Execute a command on the base node.

        In local mode this runs via subprocess on the current machine.
        In remote mode this runs over the Paramiko SSH session.
        """
        self._assert_safe(command)

        if self.local:
            return self._exec_local(command, timeout)

        if not self._client:
            raise RuntimeError("Not connected. Call connect() first.")
        log.debug("Remote exec: %s", command[:200])
        return _exec_on_client(self._client, command, timeout, self.host)

    def _exec_local(self, command: str, timeout: int) -> str:
        """Run a shell command locally via subprocess."""
        log.debug("Local exec: %s", command[:200])
        try:
            result = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            if result.stderr:
                log.debug("stderr: %s", result.stderr[:200])
            if not result.stdout.strip() and result.stderr.strip():
                return result.stderr
            return result.stdout
        except subprocess.TimeoutExpired:
            log.warning("Local command timed out after %ds: %s",
                        timeout, command[:80])
            return ""

    # ------------------------------------------------------------------
    # Shell wrappers (for LoggingProxy display and crackmapexec)
    # ------------------------------------------------------------------

    @staticmethod
    def _wrap_ssh(ip: str, username: str, password: str,
                  inner_cmd: str) -> str:
        """Build a display-friendly ssh command string (for logging).
        Actual execution uses Paramiko, not this shell command."""
        return (
            f"# password: {password}\n"
            f"ssh {username}@{ip} '{_shell_escape(inner_cmd)}'"
        )

    @staticmethod
    def _wrap_crackmapexec(ip: str, username: str, password: str,
                           inner_cmd: str) -> str:
        """Build a crackmapexec one-liner that runs `inner_cmd` on Windows `ip`."""
        return (
            f"crackmapexec smb {ip} -u '{_shell_escape(username)}' "
            f"-p '{_shell_escape(password)}' "
            f"-x '{_shell_escape(inner_cmd)}' --no-bruteforce 2>/dev/null"
        )

    # ------------------------------------------------------------------
    # Single-hop: base node → target (via cached Paramiko)
    # ------------------------------------------------------------------

    def exec_on_linux(self, ip: str, username: str, password: str,
                      command: str, timeout: int = COMMAND_TIMEOUT) -> str:
        """SSH from base node to a Linux target and run a command.
        Connection is cached — first call connects, subsequent calls reuse."""
        self._assert_safe(command)
        client = self._get_target_client(ip, username, password, timeout)
        return _exec_on_client(client, command, timeout, ip)

    def exec_on_windows(self, ip: str, username: str, password: str,
                        command: str, timeout: int = COMMAND_TIMEOUT) -> str:
        """Run a command on a Windows target via crackmapexec from base node."""
        self._assert_safe(command)
        wrapped = self._wrap_crackmapexec(ip, username, password, command)
        return self.exec_on_kali(wrapped, timeout=timeout)

    # ------------------------------------------------------------------
    # Double-hop: base node → gateway → target (cached)
    # ------------------------------------------------------------------

    def exec_via_gateway_linux(
        self,
        gw_ip: str, gw_user: str, gw_pass: str,
        target_ip: str, target_user: str, target_pass: str,
        command: str,
        timeout: int = COMMAND_TIMEOUT,
    ) -> str:
        """Base → gateway → target (Linux→Linux). Both hops are cached."""
        self._assert_safe(command)
        gw_client = self._get_gateway_client(gw_ip, gw_user, gw_pass, timeout)
        target_client = self._get_cached_client(
            target_ip, target_user, target_pass, timeout,
            via_client=gw_client,
        )
        return _exec_on_client(target_client, command, timeout, target_ip)

    def exec_via_gateway_windows(
        self,
        gw_ip: str, gw_user: str, gw_pass: str,
        target_ip: str, target_user: str, target_pass: str,
        command: str,
        timeout: int = COMMAND_TIMEOUT,
    ) -> str:
        """Base → gateway → crackmapexec target (Linux→Windows)."""
        self._assert_safe(command)
        inner = self._wrap_crackmapexec(
            target_ip, target_user, target_pass, command,
        )
        return self._exec_on_gateway(gw_ip, gw_user, gw_pass, inner, timeout)

    def _exec_on_gateway(self, gw_ip: str, gw_user: str, gw_pass: str,
                         command: str, timeout: int = COMMAND_TIMEOUT) -> str:
        """Run a shell command on a gateway machine (cached connection)."""
        self._assert_safe(command)
        gw_client = self._get_gateway_client(gw_ip, gw_user, gw_pass, timeout)
        return _exec_on_client(gw_client, command, timeout, gw_ip)

    def ping_via_gateway(
        self,
        gw_ip: str, gw_user: str, gw_pass: str,
        target_ip: str,
        timeout: int = COMMAND_TIMEOUT,
    ) -> str:
        """Ping target_ip from a gateway machine."""
        ping_cmd = f"ping -c 1 -W 2 {target_ip} 2>/dev/null"
        return self._exec_on_gateway(gw_ip, gw_user, gw_pass, ping_cmd, timeout)

    def nmap_via_gateway(
        self,
        gw_ip: str, gw_user: str, gw_pass: str,
        target_ip: str,
        timeout: int = 120,
    ) -> str:
        """Run nmap against target_ip from a gateway."""
        nmap_cmd = (
            f"nmap -sT -sV --top-ports 1000 -T4 --open "
            f"{target_ip} 2>/dev/null"
        )
        return self._exec_on_gateway(gw_ip, gw_user, gw_pass, nmap_cmd, timeout)

    def rpcclient_via_gateway(
        self,
        gw_ip: str, gw_user: str, gw_pass: str,
        target_ip: str, target_user: str, target_pass: str,
        rpc_command: str,
        timeout: int = COMMAND_TIMEOUT,
    ) -> str:
        """Run rpcclient against a Windows/AD target from a gateway."""
        safe_pass = _shell_escape(target_pass)
        rpc_cmd = (
            f"rpcclient -U '{_shell_escape(target_user)}%{safe_pass}' "
            f"{target_ip} -c '{_shell_escape(rpc_command)}' 2>/dev/null"
        )
        return self._exec_on_gateway(gw_ip, gw_user, gw_pass, rpc_cmd, timeout)

    def curl_via_gateway(
        self,
        gw_ip: str, gw_user: str, gw_pass: str,
        curl_cmd: str,
        timeout: int = COMMAND_TIMEOUT,
    ) -> str:
        """Run a curl command from a gateway."""
        self._assert_safe(curl_cmd)
        return self._exec_on_gateway(gw_ip, gw_user, gw_pass, curl_cmd, timeout)

    # ------------------------------------------------------------------

    def close(self) -> None:
        self.close_hop_cache()
        if self._client:
            self._client.close()
            self._client = None
            log.info("Disconnected from %s.", self.host)

    @staticmethod
    def _assert_safe(command: str) -> None:
        for pattern in DANGEROUS_PATTERNS:
            if re.search(pattern, command, re.IGNORECASE):
                raise ValueError(
                    f"Refusing to execute potentially dangerous command "
                    f"(matched '{pattern}'): {command[:80]}"
                )

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *args):
        self.close()
