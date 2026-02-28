"""Maps port numbers and process names to canonical service names
that can be compared against the xlsx inventory."""
from __future__ import annotations

PORT_TO_SERVICE = {
    22: "SSH",
    25: "Postfix",
    53: "Bind",
    80: "HTTP",
    110: "POP3",
    123: "Chronyd",
    143: "Dovecot",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "Postfix",
    587: "Postfix",
    636: "LDAPS",
    993: "Dovecot",
    995: "POP3S",
    3000: "Fireeye",
    3128: "Squid",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5601: "Kibana",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    9200: "Elasticsearch",
    9300: "Elasticsearch",
}

PROCESS_TO_SERVICE = {
    "sshd": "SSH",
    "httpd": "HTTP",
    "apache2": "HTTP",
    "nginx": "HTTP",
    "mysqld": "MySQL",
    "mariadbd": "MySQL",
    "mariadb": "MySQL",
    "named": "Bind",
    "chronyd": "Chronyd",
    "ntpd": "Chronyd",
    "postfix": "Postfix",
    "master": "Postfix",
    "dovecot": "Dovecot",
    "squid": "Squid",
    "smbd": "SMB",
    "samba": "SMB",
    "elasticsearch": "Elasticsearch",
    "java": "Java-App",
    "kibana": "Kibana",
    "logstash": "Logstash",
    "gitlab-workhorse": "Gitlab",
    "gitaly": "Gitlab",
    "puma": "Gitlab",
    "sidekiq": "Gitlab",
    "unicorn": "Gitlab",
    "php-fpm": "PHP-FPM",
    "roundcube": "Roundcubemail",
    "zammad": "Zammad",
}

# Map xlsx service names to broader match terms for comparison
SERVICE_ALIASES = {
    "elastic stack (elasticsearch, kibana, logstash)": [
        "Elasticsearch", "Kibana", "Logstash",
    ],
    "elastic stack": ["Elasticsearch", "Kibana", "Logstash"],
    "elasticsearch": ["Elasticsearch"],
    "bind": ["Bind"],
    "chronyd": ["Chronyd"],
    "wordpress": ["WordPress", "HTTP", "HTTPS", "PHP-FPM", "MySQL"],
    "magento": ["Magento", "HTTP", "HTTPS", "PHP-FPM", "MySQL"],
    "postfix + dovecot + roundcubemail": [
        "Postfix", "Dovecot", "Roundcubemail", "HTTP", "HTTPS",
    ],
    "postfix": ["Postfix"],
    "dovecot": ["Dovecot"],
    "mysql": ["MySQL"],
    "squid": ["Squid"],
    "gitlab": ["Gitlab", "HTTP", "HTTPS"],
    "orangehrm": ["OrangeHRM", "HTTP", "HTTPS", "PHP-FPM"],
    "zammad": ["Zammad", "HTTP", "HTTPS"],
    "ad": ["LDAP", "SMB", "Kerberos"],
    "dns": ["Bind"],
    "ad,dns": ["LDAP", "SMB", "Kerberos", "Bind"],
    "file sharing": ["SMB"],
    "prtg": ["PRTG", "HTTP", "HTTPS"],
    "firewall": ["Firewall", "HTTPS", "PAN-OS WebUI"],
    "fireeye edr": ["Fireeye", "FireEye WebUI"],
    "custom": ["HTTP", "HTTPS"],
}

# Services that are always expected on any machine and should not be flagged
ALWAYS_EXPECTED = {"SSH", "RDP"}


def match_service(port: int, process_name: str) -> str:
    """Resolve a (port, process) pair to a canonical service name."""
    # Process name takes priority
    if process_name:
        proc_lower = process_name.lower().split("/")[-1]  # strip path
        for proc_key, svc in PROCESS_TO_SERVICE.items():
            if proc_key in proc_lower:
                return svc

    # Fall back to port number
    if port in PORT_TO_SERVICE:
        return PORT_TO_SERVICE[port]

    return f"Unknown({port})"


def is_service_expected(service_name: str, expected_services: list[str]) -> bool:
    """Check if a discovered service matches the expected services from xlsx."""
    if service_name in ALWAYS_EXPECTED:
        return True

    for expected in expected_services:
        expected_lower = expected.strip().lower()
        # Direct name match
        if service_name.lower() == expected_lower:
            return True
        # Check aliases
        aliases = SERVICE_ALIASES.get(expected_lower, [])
        if service_name in aliases:
            return True

    return False
