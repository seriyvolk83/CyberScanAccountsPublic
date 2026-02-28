from __future__ import annotations

import openpyxl
from .models import Machine, OSType


OS_TYPE_MAP = {
    "centos6": OSType.CENTOS6,
    "centos7": OSType.CENTOS7,
    "centos8": OSType.CENTOS8,
    "2008r2": OSType.WIN2008R2,
    "2012r2": OSType.WIN2012R2,
    "windows 7": OSType.WIN7,
    "windows 10": OSType.WIN10,
    "xubuntu 20.04": OSType.XUBUNTU,
    "panos": OSType.PANOS,
    "fireeye": OSType.FIREEYE,
    "student kali": OSType.KALI,
}


def _parse_os_type(raw: str) -> OSType:
    if not raw:
        return OSType.UNKNOWN
    key = raw.strip().lower()
    return OS_TYPE_MAP.get(key, OSType.UNKNOWN)


def _is_checked(val) -> bool:
    if val is None:
        return False
    s = str(val).strip().upper()
    return s in ("X", "1", "TRUE", "YES")


def _parse_services(raw) -> list[str]:
    if not raw:
        return []
    text = str(raw).strip()

    # Don't split on separators that are inside parentheses
    # e.g. "Elastic Stack (Elasticsearch, Kibana, Logstash)"
    # should remain as one entry
    depth = 0
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1

    # If we have unbalanced or content inside parens with commas, keep as-is
    if "(" in text:
        # Split by " + " (with spaces) which is the real service separator
        if " + " in text:
            return [p.strip() for p in text.split(" + ") if p.strip()]
        return [text]

    parts = []
    for sep in [" + ", ", ", ","]:
        if sep in text:
            parts = [p.strip() for p in text.split(sep) if p.strip()]
            break
    if not parts:
        parts = [text]
    return parts


def parse_inventory(xlsx_path: str) -> list[Machine]:
    wb = openpyxl.load_workbook(xlsx_path, data_only=True)
    ws = wb.active

    machines = []
    header_found = False

    for row in ws.iter_rows(min_row=1, values_only=True):
        # Find the header row with "NAME" in first column
        if not header_found:
            if row and str(row[0]).strip().upper() == "NAME":
                header_found = True
            continue

        # Skip empty rows and zone header rows (MGMT, DMZ, etc.)
        if not row or not row[0]:
            continue

        name = str(row[0]).strip() if row[0] else ""
        ip = str(row[1]).strip() if row[1] else ""

        # Skip rows without a valid IP (zone headers, blank rows, subnet entries)
        if not ip or ip == "None" or "/" in ip:
            continue

        fqdn = str(row[2]).strip() if row[2] else ""
        zone = str(row[3]).strip() if row[3] else ""
        service = str(row[5]).strip() if row[5] else ""
        usage = str(row[6]).strip() if row[6] else ""
        os_type_raw = str(row[7]).strip() if row[7] else ""

        # Skip if no OS type (not a real machine row)
        if not os_type_raw or os_type_raw == "None":
            continue

        username = str(row[8]).strip() if row[8] else ""
        password = str(row[9]).strip() if row[9] else ""

        http = _is_checked(row[10]) if len(row) > 10 else False
        https = _is_checked(row[11]) if len(row) > 11 else False
        ssh = _is_checked(row[12]) if len(row) > 12 else False
        rdp = _is_checked(row[13]) if len(row) > 13 else False

        app_login = str(row[15]).strip() if len(row) > 15 and row[15] else ""
        app_user = str(row[16]).strip() if len(row) > 16 and row[16] else ""
        app_pass = str(row[17]).strip() if len(row) > 17 and row[17] else ""

        # Clean up "None" strings
        for field_name in ["app_login", "app_user", "app_pass"]:
            if locals()[field_name] == "None":
                locals()[field_name]  # Can't reassign locals easily

        if app_login == "None":
            app_login = ""
        if app_user == "None":
            app_user = ""
        if app_pass == "None":
            app_pass = ""

        machines.append(Machine(
            name=name,
            ip=ip,
            fqdn=fqdn if fqdn != "None" else "",
            zone=zone if zone != "None" else "",
            os_type=_parse_os_type(os_type_raw),
            username=username if username != "None" else "",
            password=password if password != "None" else "",
            expected_services=_parse_services(service),
            primary_usage=usage if usage != "None" else "",
            ssh_available=ssh,
            rdp_available=rdp,
            https_available=https,
            http_available=http,
            app_login_url=app_login,
            app_username=app_user,
            app_password=app_pass,
        ))

    return machines
