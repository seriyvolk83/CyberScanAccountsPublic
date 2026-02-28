KALI_EXTERNAL_IP = "198.18.101.37"
KALI_INTERNAL_IP = "10.99.0.242"
KALI_USER = "kali"
KALI_PASSWORD = "root66"

DEFAULT_XLSX = "input_documents/Service Catalog ldil.vle.fi.xlsx"
DEFAULT_OUTPUT = "account_discovery_report.pdf"
PROGRESS_DIR = "report"
COMMITS_DIR = "report/commits"

SSH_TIMEOUT = 15
COMMAND_TIMEOUT = 30
NMAP_TIMEOUT = 120

# Regex patterns for commands that must never be executed on targets.
# Each pattern is matched with re.search against the full command string.
# Use word boundaries (\b) to avoid false positives on substrings
# (e.g. "orangehrm" should not match "rm", "/etc/passwd" should not
# match the "passwd" command, "--format" should not match "format").
DANGEROUS_PATTERNS = [
    r"\brm\s+-",            # rm -rf, rm -f, etc. (not "orangehrm")
    r"\brmdir\b",
    r"\bmkfs\b",
    r"\bdd\s+if=",          # dd if=... (destructive disk write)
    r"\bformat\b\s+\w+:",   # format C: (Windows), not --format=csv
    r"\bDROP\s+",           # SQL DROP
    r"\bDELETE\s+FROM\b",   # SQL DELETE FROM
    r"\bINSERT\s+INTO\b",   # SQL INSERT INTO
    r"\bUPDATE\s+\S+\s+SET\b",  # SQL UPDATE ... SET
    r"\bCREATE\s+(TABLE|DATABASE|USER)\b",
    r"\bALTER\s+(TABLE|USER)\b",
    r"\buseradd\b",
    r"\buserdel\b",
    r"\busermod\b",
    r"(?<!/etc/)\bpasswd\b(?!\s*;?\s*2>)",  # "passwd" command, not /etc/passwd or passwd file reads
    r"\bshutdown\b",
    r"\breboot\b",
    r"\bhalt\b",
    r"\bpoweroff\b",
    r"\biptables\b",
    r"\bfirewall-cmd\b",
    r"[^-0-9]>\s*/(?!dev/null)",   # > /file (redirect overwrite), not 2>/dev/null
    r">>\s*/(?!dev/null)",          # >> /file (redirect append), not >>/dev/null
]
