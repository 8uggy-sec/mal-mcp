"""Shared, offline parsing of untrusted static analysis strings."""

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from .network import is_public_ioc_ip


_SCHEMA_DOMAINS = (
    "schemas.microsoft.com",
    "schemas.openxmlformats.org",
    "www.w3.org",
    "tempuri.org",
    "purl.org",
    "xml.org",
    "xmlsoap.org",
    "oasis-open.org",
)

_TLD_PATTERN = r"(?:com|net|org|io|ru|cn|xyz|top|info|biz|me|online|site|cc|tk|to|pw|su|onion|co|uk|de|fr|jp|br|us|gov|edu|app|dev)"
_URL_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    rf"(?<![\w./\\-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{{0,61}}[a-zA-Z0-9])?\.)+{_TLD_PATTERN}(?![\w-]|\.\w)",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?!\w|\.\w)")
_PDB_RE = re.compile(r"[a-zA-Z]:\\[^\x00-\x1f<>\":|?*]+\.pdb", re.IGNORECASE)
_FILE_PATH_RE = re.compile(
    r"(?:[a-zA-Z]:\\|%[a-zA-Z_]+%\\)(?:Users|ProgramData|Windows|temp|Documents|Downloads|AppData|Local|Roaming)"
    r"\\[^\x00-\x1f<>\":|?* ]+\.(?:exe|dll|dat|bin|bat|cmd|vbs|ps1|tmp|txt|ico|png|jpg|sys|js|hta|zip)",
    re.IGNORECASE,
)
_REG_KEY_RE = re.compile(
    r"(?i)\b(?:HKLM|HKCU|HKCR|HKU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS)"
    r"\\[^\s\"'<>]{3,220}"
)

_COMMAND_TRIGGERS = (
    "cmd.exe", "powershell", "ping ", "del /", "reg add", "net user", "net localgroup",
    "wscript", "cscript", "bitsadmin", "certutil", "vssadmin", "schtasks", "sc.exe",
    "rundll32", "regsvr32", "mshta", "curl ", "wget ",
)


def defang_text(text: str) -> str:
    """Defang HTTP(S), domains and IPv4, including uppercase and uncommon URL suffixes."""
    text = re.sub(r"(?i)(https?://)[^/\s@]+@", r"\1[REDACTED]@", text)
    text = re.sub(r"(?i)http(s?)://", lambda m: "hxxp" + m[1].lower() + "://", text)
    text = re.sub(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})\b", r"\1[.]\2", text)
    text = re.sub(r"(hxxps?://(?:\[REDACTED\]@)?)([A-Za-z0-9.-]+)",
                  lambda m: m[1] + m[2].replace(".", "[.]") if not m[2].replace(".", "").isdigit() else m[0], text)
    return re.sub(
        rf"(?<![\w.-])(?:[a-zA-Z0-9-]+\.)+{_TLD_PATTERN}\b",
        lambda match: match.group(0).replace(".", "[.]"),
        text,
        flags=re.IGNORECASE,
    )


def _schema_host(host: str) -> bool:
    return any(host == name or host.endswith("." + name) for name in _SCHEMA_DOMAINS)


def analyze_strings(strings_text: str, *, bounded: bool = True) -> dict[str, Any]:
    """Extract candidates without resolving names or contacting hosts."""
    raw_urls: set[str] = set()
    domains: set[str] = set()
    for match in _URL_RE.finditer(strings_text):
        url = match.group(0).rstrip(".,;:)}>\"'")
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower().rstrip(".")
            port = parts.port
        except ValueError:
            continue
        if not host or _schema_host(host):
            continue
        # Avoid mistaking an HTTP prefix concatenated with another program
        # string for a URL. Retain single-label intranet paths and ports.
        if "." not in host and ":" not in host and not (parts.path or port):
            continue
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if len(host) > 253 or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in host.split(".")
            ):
                continue
            domains.add(host)
        raw_urls.add(url)

    for match in _DOMAIN_RE.finditer(strings_text):
        domain = match.group(0).lower()
        if len(domain) <= 253 and not _schema_host(domain):
            domains.add(domain)

    ips: set[str] = set()
    for match in _IPV4_RE.finditer(strings_text):
        if is_public_ioc_ip(match.group(0)):
            ips.add(match.group(0))

    pdb_paths: set[str] = set()
    for match in _PDB_RE.finditer(strings_text):
        pdb_paths.add(match.group(0)[:260])

    commands: set[str] = set()
    for line in strings_text.splitlines():
        cleaned = line.strip()
        if not 8 <= len(cleaned) <= 300:
            continue
        lower = cleaned.lower()
        if any(trigger in lower for trigger in _COMMAND_TRIGGERS):
            commands.add(cleaned)
        if bounded and len(commands) >= 75:
            break

    file_paths: set[str] = set()
    for match in _FILE_PATH_RE.finditer(strings_text):
        file_paths.add(match.group(0))
        if bounded and len(file_paths) >= 75:
            break

    registry_keys: set[str] = set()
    for match in _REG_KEY_RE.finditer(strings_text):
        registry_keys.add(match.group(0)[:240])
        if bounded and len(registry_keys) >= 75:
            break

    def _bounded(values: set[str], limit: int = 75) -> list[str]:
        return sorted(values)[:limit] if bounded else sorted(values)

    raw_url_list = _bounded(raw_urls, 100)
    iocs = {
        "urls": [defang_text(item) for item in raw_url_list],
        "domains": [item.replace(".", "[.]") for item in _bounded(domains)],
        "ipv4": [defang_text(item) for item in _bounded(ips)],
        "pdb_paths": _bounded(pdb_paths, 30),
        "commands": [defang_text(item) for item in _bounded(commands)],
        "file_paths": _bounded(file_paths),
        "registry_keys": _bounded(registry_keys),
    }
    return {"iocs": iocs, "raw_urls": raw_url_list}


def extract_capa_ttps(text: str) -> list[str]:
    ttps: list[str] = []
    for line in text.splitlines():
        cleaned = line.strip()
        if not cleaned or cleaned.startswith(("=== BEGIN", "=== END", "[Metadata")):
            continue
        if not any(marker in cleaned for marker in ("ATT&CK", "MBC", "[T", "[B", "[E", "[C")):
            continue
        if not re.search(r"\[(?:T\d{4}(?:\.\d{3})?|[A-Z]\d{4}(?:\.\d+)?|[A-Z]\d{3,4}(?:\.\d+)?)\]", cleaned):
            continue
        normalized = re.sub(r"\s+", " ", cleaned).strip(" ?")
        if normalized and not set(normalized) <= {"?", "=", "-", " "} and normalized not in ttps:
            ttps.append(normalized)
        if len(ttps) >= 60:
            break
    return ttps
