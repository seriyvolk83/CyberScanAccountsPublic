"""Generate security notes for discovered services on a machine."""
from __future__ import annotations

from ..models import DiscoveredService


def analyse_services(services: list[DiscoveredService]) -> list[str]:
    """Return a list of security observations based on discovered services."""
    notes: list[str] = []
    ports = {svc.port for svc in services}
    svc_names = {svc.service_name for svc in services}

    # --- HTTP without HTTPS redirect ---
    if 80 in ports and 443 in ports:
        notes.append(
            "Port 80 (HTTP) is open alongside 443 (HTTPS). "
            "Plain HTTP should redirect to HTTPS; otherwise credentials "
            "and data may be transmitted unencrypted."
        )
    elif 80 in ports and 443 not in ports:
        notes.append(
            "Port 80 (HTTP) is open with no HTTPS (443). "
            "All traffic is unencrypted — passwords and session tokens "
            "are exposed to network sniffing."
        )

    # --- Unexpected / unknown services ---
    unexpected = [s for s in services if not s.is_expected]
    if unexpected:
        names = ", ".join(
            f"{s.service_name} (port {s.port})" for s in unexpected
        )
        notes.append(
            f"Unexpected service(s): {names}. "
            "Undocumented services increase the attack surface and should "
            "be reviewed — disable if not required."
        )

    # --- Known risky defaults ---
    for svc in services:
        if svc.port == 3306 and svc.service_name == "MySQL":
            # MySQL listening on all interfaces
            if svc.raw_info and ("0.0.0.0" in svc.raw_info or "*:" in svc.raw_info):
                notes.append(
                    "MySQL (port 3306) is listening on all interfaces. "
                    "Bind to 127.0.0.1 unless remote access is required."
                )

        if svc.port == 9200 and "Elasticsearch" in svc.service_name:
            notes.append(
                "Elasticsearch (port 9200) is network-accessible. "
                "Ensure X-Pack security is enabled and authentication is required."
            )

        if svc.port == 5601 and "Kibana" in svc.service_name:
            notes.append(
                "Kibana (port 5601) is network-accessible. "
                "Restrict access to authorised users via reverse proxy or firewall."
            )

    # --- LDAP without TLS ---
    if 389 in ports and 636 not in ports:
        notes.append(
            "LDAP (port 389) without LDAPS (636). "
            "Directory queries including bind credentials are sent in cleartext."
        )

    # --- POP3/IMAP without TLS ---
    if 110 in ports and 995 not in ports:
        notes.append(
            "POP3 (port 110) without POP3S (995). "
            "Email credentials may be transmitted in cleartext."
        )
    if 143 in ports and 993 not in ports:
        notes.append(
            "IMAP (port 143) without IMAPS (993). "
            "Email credentials may be transmitted in cleartext."
        )

    return notes
