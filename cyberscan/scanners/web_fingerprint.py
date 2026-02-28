"""Fetch HTTP(S) pages and identify the web application by content signatures."""
from __future__ import annotations

import logging
import re

log = logging.getLogger(__name__)

# Each entry: (signature_regex_on_body, service_name)
# Order matters — first match wins.  Patterns are case-insensitive.
_SIGNATURES = [
    # WordPress
    (r'<meta[^>]+name=["\']generator["\'][^>]+WordPress', "WordPress"),
    (r'/wp-content/', "WordPress"),
    (r'/wp-includes/', "WordPress"),
    (r'/wp-login\.php', "WordPress"),

    # GitLab
    (r'<meta[^>]+content=["\']GitLab', "Gitlab"),
    (r'gon\.gitlab', "Gitlab"),
    (r'gitlab-logo', "Gitlab"),

    # Magento
    (r'<meta[^>]+content=["\']Magento', "Magento"),
    (r'/static/version\d+/', "Magento"),
    (r'Mage\.Cookies', "Magento"),
    (r'magento', "Magento"),

    # Zammad
    (r'<meta[^>]+name=["\']application-name["\'][^>]+Zammad', "Zammad"),
    (r'zammad', "Zammad"),

    # OrangeHRM
    (r'OrangeHRM', "OrangeHRM"),
    (r'orangehrm', "OrangeHRM"),

    # Roundcube
    (r'roundcube', "Roundcubemail"),
    (r'rcmloginuser', "Roundcubemail"),

    # Kibana
    (r'kibana', "Kibana"),
    (r'kbn-injected-metadata', "Kibana"),

    # Elasticsearch (direct HTTP)
    (r'"cluster_name"', "Elasticsearch"),
    (r'"tagline"\s*:\s*"You Know, for Search"', "Elasticsearch"),

    # PAN-OS web UI
    (r'Palo Alto Networks', "PAN-OS WebUI"),
    (r'/php/login\.php', "PAN-OS WebUI"),

    # FireEye web UI
    (r'FireEye', "FireEye WebUI"),
    (r'fireeye', "FireEye WebUI"),

    # PRTG
    (r'PRTG', "PRTG"),
    (r'prtg', "PRTG"),

    # Squid proxy error pages
    (r'squid', "Squid"),

    # Generic Apache / Nginx default pages (low priority — keep last)
    (r'Apache/[\d.]+ .* Server at', "Apache-Default"),
    (r'Welcome to nginx', "Nginx-Default"),
]


def fingerprint_http(proxy, machine_ip: str, port: int,
                     timeout: int = 10) -> str | None:
    """Fetch the HTTP(S) page at machine_ip:port and return the identified
    service name, or None if unrecognised.

    Uses curl with -L (follow redirects) and grabs the first 8KB of the body.
    """
    scheme = "https" if port == 443 or port == 8443 else "http"
    url = f"{scheme}://{machine_ip}:{port}/"

    cmd = (
        f"curl -skL --connect-timeout 5 --max-time {timeout} "
        f"-o - -w '\\n__HTTP_CODE__:%{{http_code}}' "
        f"'{url}' 2>/dev/null | head -c 8192"
    )

    try:
        output = proxy.exec_curl(cmd, timeout=timeout + 5)
    except Exception as e:
        log.debug("HTTP fingerprint failed for %s:%d: %s", machine_ip, port, e)
        return None

    if not output or not output.strip():
        return None

    # Check each signature
    for pattern, service_name in _SIGNATURES:
        if re.search(pattern, output, re.IGNORECASE):
            log.info("Fingerprinted %s:%d as %s", machine_ip, port, service_name)
            return service_name

    # Log HTTP code if we got a response but no match
    code_match = re.search(r'__HTTP_CODE__:(\d+)', output)
    if code_match:
        code = code_match.group(1)
        log.debug("HTTP %s from %s:%d but no signature matched",
                  code, machine_ip, port)

    return None
