"""Static multi-stage candidate extraction, guarded stage retrieval, and recursive triage.

This module never executes a sample or a retrieved artifact. Network retrieval is
optional and feature-gated behind ``MAL_MCP_ENABLE_STAGE_FETCH``.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import hashlib
import http.client
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import socket
import ssl
import struct
from typing import Any, Optional
from urllib.parse import unquote, urljoin, urlsplit
import zipfile
import zlib

import pefile

from ..helpers import get_run_temp_dir
from ..reporting import result_status
from ..security import (
    collect_full_output,
    feature_enabled,
    redact_credentials,
    require_sample_file,
    validate_output_path,
    wrap_untrusted_data,
)
from .network import is_public_ioc_ip
from .static import (
    capa_analyze,
    die_analyze,
    entropy_analysis,
    floss_extract_strings,
    pe_info,
    sigcheck_analyze,
    yara_scan,
)

FETCH_FEATURE = "MAL_MCP_ENABLE_STAGE_FETCH"
MAX_SCAN_BYTES = 64 * 1024 * 1024
MAX_STRING_SCAN_BYTES = 16 * 1024 * 1024
MAX_ARTIFACT_BYTES = 32 * 1024 * 1024
MAX_TOTAL_ARTIFACT_BYTES = 128 * 1024 * 1024
MAX_CANDIDATES = 50
MAX_ZIP_MEMBERS = 25
MAX_ZIP_TOTAL_BYTES = 64 * 1024 * 1024
MAX_STAGE_ANALYSIS_STAGES = 50
MAX_FETCH_ATTEMPTS = 10
DEFAULT_FETCH_BYTES = 16 * 1024 * 1024
MAX_FETCH_BYTES = 64 * 1024 * 1024
MAX_REDIRECTS = 3
MAX_URLS_PER_STAGE = 100
MAX_URL_LENGTH = 2048

_DISABLED_FETCH_MESSAGE = (
    f"Error: Refused. Feature '{FETCH_FEATURE}' is disabled by default for security.\n"
    f"To enable this capability in your Flare-VM sandbox, set environment variable {FETCH_FEATURE}=1."
)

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
    rf"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{{0,61}}[a-zA-Z0-9])?\.)+{_TLD_PATTERN}\b",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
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

_SCRIPT_EXTENSIONS = {
    ".ps1": "script:ps1",
    ".psm1": "script:ps1",
    ".bat": "script:bat",
    ".cmd": "script:bat",
    ".vbs": "script:vbs",
    ".vbe": "script:vbs",
    ".js": "script:js",
    ".jse": "script:js",
    ".hta": "script:hta",
    ".wsf": "script:wsf",
    ".sh": "script:sh",
    ".py": "script:python",
}

_DOWNLOAD_TOKENS = (
    "urldownloadtofile", "internetopenurl", "internetreadfile", "internetopen",
    "winhttpopen", "winhttpconnect", "winhttpsendrequest", "httpsendrequest",
    "urlopenblockingstream", "invoke-webrequest", "downloadstring", "downloadfile",
    "webclient", "start-bitstransfer", "bitsadmin", "certutil -urlcache",
    "curl ", "wget ", "http request", "http client", "send request", "download url",
)
_DROPPER_TOKENS = (
    "writefile", "createfile", "copyfile", "movefile", "setfileattributes",
    "drop file", "write file", "create file", "add section", "add entrypoint",
    "move file", "copy file",
)
_EXEC_TOKENS = (
    "createprocess", "shellexecute", "winexec", "cmd.exe", "powershell", "pwsh",
    "wscript", "cscript", "mshta", "rundll32", "regsvr32", "startprocess",
    "command and scripting interpreter", "process creation",
)
_PERSIST_TOKENS = (
    "currentversion\\run", "currentversion\\runonce", "\\startup", "schtasks",
    "create service", "createservice", "sc create", "startup folder",
    "scheduled task", "registry run", "modify registry",
)
_ANTI_TOKENS = (
    "isdebuggerpresent", "checkremotedebuggerpresent", "gettickcount",
    "queryperformancecounter", "ntqueryinformationprocess", "anti-debug", "anti-vm",
    "virtualbox", "vmware",
)

_RESOURCE_TYPES = {
    1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING",
    9: "ACCELERATOR", 10: "RCDATA", 11: "MESSAGETABLE", 12: "GROUP_CURSOR",
    14: "GROUP_ICON", 16: "VERSION", 24: "MANIFEST",
}
_NON_PAYLOAD_HIGH_ENTROPY_RESOURCE_TYPES = {
    "CURSOR", "BITMAP", "ICON", "GROUP_CURSOR", "GROUP_ICON", "MANIFEST",
    "VERSION", "STRING", "DIALOG", "MENU", "ACCELERATOR",
}


class _FetchError(Exception):
    """Raised when a guarded static stage retrieval cannot be completed."""


class _FetchRefusal(_FetchError):
    """Raised when a URL fails a security validation rule."""


def _defang_text(text: str) -> str:
    """Defang URLs, domains, and IPv4 addresses for reporting."""
    text = re.sub(r"https?://", lambda m: m.group(0).replace("http", "hxxp"), text)
    text = re.sub(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b", r"\1.\2.\3[.]\4", text)
    text = re.sub(
        rf"\b(?:[a-zA-Z0-9-]+\.)+{_TLD_PATTERN}\b",
        lambda match: match.group(0).replace(".", "[.]"),
        text,
        flags=re.IGNORECASE,
    )
    return text


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hash_file_all(path: Path) -> tuple[str, str, str, int]:
    """Return (md5, sha1, sha256, size) using bounded streaming reads."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest(), size


def _entropy_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / length
            entropy -= probability * math.log2(probability)
    return entropy


def _sanitize_filename(name: str, default: str = "stage.bin") -> str:
    """Flatten and sanitize an untrusted filename for storage under the output root."""
    raw = str(name or "").replace("\\", "/").split("/")[-1]
    raw = unquote(raw)
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("._ ")
    if not cleaned:
        cleaned = default
    stem, dot, ext = cleaned.rpartition(".")
    if not dot:
        stem, ext = cleaned, ""
    ext = ext[:16]
    stem = stem[:80 - len(ext)] if ext else stem[:80]
    stem = stem.rstrip("._ ") or "stage"
    reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
    if stem.upper() in reserved:
        stem = f"_{stem}"
    filename = f"{stem}.{ext}" if ext else stem
    return filename[:100] or default


def _parse_pe_at(data: bytes, offset: int) -> Optional[dict[str, Any]]:
    """Validate an MZ/PE header at offset and compute the bounded raw payload end."""
    length = len(data)
    if offset < 0 or offset + 0x40 > length or data[offset:offset + 2] != b"MZ":
        return None
    try:
        e_lfanew = struct.unpack_from("<I", data, offset + 0x3C)[0]
    except struct.error:
        return None
    if not (0x40 <= e_lfanew <= 0x10000):
        return None
    pe_offset = offset + e_lfanew
    if pe_offset + 24 > length or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        return None
    coff_offset = pe_offset + 4
    try:
        _machine, section_count = struct.unpack_from("<HH", data, coff_offset)
        size_optional = struct.unpack_from("<H", data, coff_offset + 16)[0]
        characteristics = struct.unpack_from("<H", data, coff_offset + 18)[0]
    except struct.error:
        return None
    if section_count < 1 or section_count > 96 or size_optional < 64:
        return None
    optional_offset = coff_offset + 20
    if optional_offset + size_optional > length:
        return None
    try:
        magic = struct.unpack_from("<H", data, optional_offset)[0]
    except struct.error:
        return None
    if magic not in (0x10B, 0x20B):
        return None
    try:
        size_headers = struct.unpack_from("<I", data, optional_offset + 60)[0]
    except struct.error:
        return None
    section_table = optional_offset + size_optional
    if section_table + section_count * 40 > length:
        return None
    max_end = max(size_headers, section_table + section_count * 40 - offset)
    for index in range(section_count):
        section_offset = section_table + index * 40
        try:
            raw_size, raw_pointer = struct.unpack_from("<II", data, section_offset + 16)
        except struct.error:
            return None
        if raw_size and raw_pointer:
            max_end = max(max_end, raw_pointer + raw_size)
    if max_end < 64:
        return None
    end = min(offset + max_end, length)
    if end - offset < 64:
        return None
    return {
        "end": end,
        "is_dll": bool(characteristics & 0x2000),
        "is_64": magic == 0x20B,
        "too_large": max_end > MAX_ARTIFACT_BYTES,
    }


def _is_probably_text(data: bytes) -> bool:
    sample = data[:8192]
    if not sample:
        return False
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    if b"\x00" in sample:
        return False
    printable = sum(1 for byte in sample if byte in (9, 10, 13) or 0x20 <= byte <= 0x7E)
    return printable / len(sample) >= 0.85


def _detect_file_type(data: bytes, name: str = "") -> str:
    """Classify a blob using bounded magic/content checks; no execution."""
    if data.startswith(b"MZ"):
        info = _parse_pe_at(data, 0)
        if info:
            return "pe64" if info["is_64"] else "pe32"
        return "mz"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "archive:7z"
    if data.startswith(b"Rar!\x1a\x07"):
        return "archive:rar"
    if data.startswith(b"\x1f\x8b"):
        return "archive:gzip"
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if data.startswith(b"\x7fELF"):
        return "elf"

    suffix = Path(name).suffix.lower() if name else ""
    script_type = _SCRIPT_EXTENSIONS.get(suffix)
    if _is_probably_text(data):
        preview = data[:8192]
        try:
            text = preview.decode("utf-8-sig")
        except UnicodeDecodeError:
            try:
                text = preview.decode("utf-16")
            except UnicodeDecodeError:
                text = preview.decode("latin-1", errors="replace")
        lower = text.lower()
        if script_type:
            return script_type
        if "powershell" in lower and any(marker in lower for marker in ("invoke-", "-enc", "downloadstring", "downloadfile", "frombase64string")):
            return "script:ps1"
        if "@echo off" in lower or "cmd.exe" in lower or "set " in lower and "\r\n" in lower:
            return "script:bat"
        if "createobject(" in lower or "wscript." in lower or "activexobject" in lower:
            return "script:vbs" if "wscript" in lower else "script:js"
        if "<script" in lower or "<hta:" in lower:
            return "script:hta"
        if lower.startswith("#!"):
            return "script:sh" if "sh" in lower.splitlines()[0] else "script"
        return "text"
    return "binary"


def _extract_ascii_utf16_strings(data: bytes, min_length: int = 5) -> tuple[str, bool]:
    """Extract bounded ASCII/UTF-16LE printable strings from a scan buffer."""
    truncated = len(data) > MAX_STRING_SCAN_BYTES
    scan = data[:MAX_STRING_SCAN_BYTES]
    ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_length)
    utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_length)
    strings: list[str] = []
    total = 0
    for match in ascii_re.finditer(scan):
        value = match.group()[:2048].decode("ascii", errors="replace")
        strings.append(value)
        total += len(value)
        if len(strings) >= 30000 or total >= 8 * 1024 * 1024:
            truncated = True
            break
    if len(strings) < 30000 and total < 8 * 1024 * 1024:
        for match in utf16_re.finditer(scan):
            value = match.group()[:4096].decode("utf-16le", errors="replace")
            strings.append(value)
            total += len(value)
            if len(strings) >= 30000 or total >= 8 * 1024 * 1024:
                truncated = True
                break
    return "\n".join(strings), truncated


def _analyze_strings_for_iocs(strings_text: str) -> dict[str, Any]:
    """Extract candidate network and host indicators from static strings."""
    raw_urls: set[str] = set()
    for match in _URL_RE.finditer(strings_text):
        url = match.group(0).rstrip(".,;:)]}>\"'")
        if not url or any(domain in url.lower() for domain in _SCHEMA_DOMAINS):
            continue
        raw_urls.add(url)

    domains: set[str] = set()
    for url in raw_urls:
        try:
            host = urlsplit(url).hostname
        except ValueError:
            host = None
        if host and not host.replace(".", "").isdigit():
            host = host.lower().rstrip(".")
            if host and not any(host == domain or host.endswith(f".{domain}") for domain in _SCHEMA_DOMAINS):
                domains.add(host)
    for match in _DOMAIN_RE.finditer(strings_text):
        domain = match.group(0).lower().rstrip(".")
        if any(domain == excluded or domain.endswith(f".{excluded}") for excluded in _SCHEMA_DOMAINS):
            continue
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
        if len(cleaned) < 8 or len(cleaned) > 300:
            continue
        lower = cleaned.lower()
        if any(trigger in lower for trigger in _COMMAND_TRIGGERS):
            commands.add(cleaned)
        if len(commands) >= 75:
            break

    file_paths: set[str] = set()
    for match in _FILE_PATH_RE.finditer(strings_text):
        file_paths.add(match.group(0))
        if len(file_paths) >= 75:
            break

    registry_keys: set[str] = set()
    for match in _REG_KEY_RE.finditer(strings_text):
        registry_keys.add(match.group(0)[:240])
        if len(registry_keys) >= 75:
            break

    def _bounded(values: set[str], limit: int = 75) -> list[str]:
        return sorted(values)[:limit]

    raw_url_list = _bounded(raw_urls, MAX_URLS_PER_STAGE)
    iocs = {
        "urls": [_defang_text(item) for item in raw_url_list],
        "domains": [_defang_text(item) for item in _bounded(domains)],
        "ipv4": [_defang_text(item) for item in _bounded(ips)],
        "pdb_paths": _bounded(pdb_paths, 30),
        "commands": [_defang_text(item) for item in _bounded(commands)],
        "file_paths": _bounded(file_paths),
        "registry_keys": _bounded(registry_keys),
    }
    return {"iocs": iocs, "raw_urls": raw_url_list}


def _merge_provenance(artifact: dict[str, Any], entry: dict[str, Any]) -> None:
    if entry not in artifact["provenance"]:
        artifact["provenance"].append(entry)


class _ExtractionContext:
    """Bounded artifact collection stored beneath an authorized output directory."""

    def __init__(self, workspace: Path) -> None:
        self.workspace = workspace
        self.extracted_dir = validate_output_path(workspace / "extracted")
        self.artifacts: list[dict[str, Any]] = []
        self.by_hash: dict[str, dict[str, Any]] = {}
        self.notes: list[str] = []
        self.bytes_written = 0
        self.limit_reached = False
        self._limit_noted = False

    def add(
        self,
        data: bytes,
        name: str,
        kind: str,
        *,
        offset: Optional[int] = None,
        detail: str = "",
        member: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        if not data:
            return None
        if len(data) > MAX_ARTIFACT_BYTES:
            self.notes.append(f"Skipped candidate {name!r}: size {len(data)} exceeds {MAX_ARTIFACT_BYTES} byte artifact limit.")
            return None
        sha256 = _sha256_bytes(data)
        entry: dict[str, Any] = {"kind": kind}
        if offset is not None:
            entry["offset"] = int(offset)
        if member:
            entry["member"] = str(member)
        if detail:
            entry["detail"] = detail

        existing = self.by_hash.get(sha256)
        if existing is not None:
            _merge_provenance(existing, entry)
            return existing

        if len(self.artifacts) >= MAX_CANDIDATES:
            if not self._limit_noted:
                self.notes.append(f"Candidate limit reached ({MAX_CANDIDATES}); additional candidates were skipped.")
                self._limit_noted = True
                self.limit_reached = True
            return None
        if self.bytes_written + len(data) > MAX_TOTAL_ARTIFACT_BYTES:
            self.notes.append(f"Skipped candidate {name!r}: total extracted artifact size limit reached.")
            self.limit_reached = True
            return None

        safe_name = _sanitize_filename(name)
        target = validate_output_path(self.extracted_dir / f"{sha256[:12]}_{safe_name}")
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            with target.open("xb") as stream:
                stream.write(data)
        except FileExistsError:
            pass
        except OSError as exc:
            self.notes.append(f"Could not save candidate {safe_name!r}: {type(exc).__name__}")
            return None

        artifact = {
            "id": f"cand_{len(self.artifacts) + 1:03d}",
            "name": safe_name,
            "path": str(target),
            "type": _detect_file_type(data, safe_name),
            "size": len(data),
            "sha256": sha256,
            "md5": hashlib.md5(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "entropy": round(_entropy_bytes(data), 2),
            "provenance": [entry],
        }
        self.by_hash[sha256] = artifact
        self.artifacts.append(artifact)
        self.bytes_written += len(data)
        return artifact


def _carve_embedded_payloads(
    data: bytes,
    ctx: _ExtractionContext,
    occupied_ranges: list[tuple[int, int]],
) -> None:
    """Carve valid embedded PE files and ZIP archives using bounded signatures."""
    position = 2
    while True:
        position = data.find(b"MZ", position)
        if position < 0:
            break
        if any(start <= position < end for start, end in occupied_ranges):
            position += 2
            continue
        info = _parse_pe_at(data, position)
        if info and not info["too_large"] and info["end"] - position >= 64:
            blob = data[position:info["end"]]
            suffix = ".dll" if info["is_dll"] else ".exe"
            artifact = ctx.add(
                blob,
                f"embedded_0x{position:x}{suffix}",
                "embedded_pe",
                offset=position,
                detail="PE32+" if info["is_64"] else "PE32",
            )
            if artifact is not None:
                occupied_ranges.append((position, info["end"]))
                position = max(position + 2, info["end"])
                continue
        position += 2

    position = 0
    zip_count = 0
    while zip_count < 5:
        position = data.find(b"PK\x03\x04", position)
        if position < 0:
            break
        if any(start <= position < end for start, end in occupied_ranges):
            position += 4
            continue
        end = _find_embedded_zip_end(data, position)
        if end:
            end = min(end, position + MAX_ARTIFACT_BYTES)
            blob = data[position:end]
            artifact = ctx.add(
                blob,
                f"embedded_zip_0x{position:x}.zip",
                "embedded_zip",
                offset=position,
                detail=f"{len(blob)} bytes",
            )
            if artifact is not None:
                occupied_ranges.append((position, end))
                zip_count += 1
                position = end
                continue
        position += 4


def _find_embedded_zip_end(data: bytes, start: int) -> Optional[int]:
    """Locate a valid end-of-central-directory record for an embedded ZIP."""
    search = start
    attempts = 0
    while attempts < 64:
        search = data.find(b"PK\x05\x06", search)
        if search < 0 or search + 22 > len(data):
            return None
        attempts += 1
        try:
            comment_length = struct.unpack_from("<H", data, search + 20)[0]
        except struct.error:
            return None
        end = search + 22 + comment_length
        if end > len(data) or end - start > MAX_ARTIFACT_BYTES:
            search = search + 4
            continue
        candidate = data[start:end]
        try:
            with zipfile.ZipFile(io.BytesIO(candidate)) as archive:
                if archive.infolist() is not None:
                    return end
        except (zipfile.BadZipFile, OSError, ValueError, zlib.error):
            pass
        search += 4
    return None


def _resource_label(entry: Any) -> str:
    name = getattr(entry, "name", None)
    if name is not None:
        value = getattr(name, "string", None)
        return str(value if value is not None else name)
    entry_id = getattr(entry, "id", None)
    if entry_id is None:
        entry_id = getattr(getattr(entry, "struct", None), "Id", "?")
    return str(entry_id)


def _walk_resources(entries: list[Any], path: Optional[list[str]] = None):
    path = path or []
    for entry in entries:
        label = _resource_label(entry)
        if not path and label.isdigit():
            label = _RESOURCE_TYPES.get(int(label), label)
        new_path = path + [label]
        directory = getattr(entry, "directory", None)
        if directory is not None:
            yield from _walk_resources(directory.entries, new_path)
        elif hasattr(entry, "data"):
            yield "/".join(new_path), entry.data.struct


def _extract_pe_resources(pe: pefile.PE, ctx: _ExtractionContext) -> None:
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if root is None:
        return
    extracted = 0
    for path, data_struct in _walk_resources(getattr(root, "entries", [])):
        if extracted >= 20:
            ctx.notes.append("PE resource extraction limit reached (20 candidate resources).")
            break
        try:
            size = int(data_struct.Size)
            rva = int(data_struct.OffsetToData)
        except (AttributeError, TypeError, ValueError):
            continue
        if size <= 0 or size > MAX_ARTIFACT_BYTES:
            continue
        try:
            blob = pe.get_data(rva, size)
        except Exception:
            continue
        if not blob:
            continue
        resource_type = path.split("/", 1)[0].upper()
        blob_type = _detect_file_type(blob, path)
        is_payload = blob_type.startswith(("pe", "zip", "archive", "script"))
        high_entropy = (
            len(blob) >= 512
            and resource_type not in _NON_PAYLOAD_HIGH_ENTROPY_RESOURCE_TYPES
            and _entropy_bytes(blob) >= 7.2
        )
        if not is_payload and not high_entropy:
            continue
        extension = {
            "pe32": ".exe", "pe64": ".exe", "zip": ".zip",
            "archive:7z": ".7z", "archive:rar": ".rar", "archive:gzip": ".gz",
        }.get(blob_type, ".bin")
        name = _sanitize_filename(f"resource_{path}{extension}", default=f"resource_{extracted + 1}.bin")
        kind = "pe_resource" if is_payload else "pe_resource_high_entropy"
        detail = f"type={blob_type}"
        if high_entropy:
            detail += f", entropy={_entropy_bytes(blob):.2f}"
        if ctx.add(blob, name, kind, detail=detail) is not None:
            extracted += 1


def _extract_zip_container(
    archive: zipfile.ZipFile,
    ctx: _ExtractionContext,
    source_label: str,
) -> None:
    total_uncompressed = 0
    extracted = 0
    for index, info in enumerate(archive.infolist()):
        if info.is_dir():
            continue
        if info.flag_bits & 0x1:
            ctx.notes.append(f"Skipped encrypted ZIP entry {info.filename!r}.")
            continue
        if extracted >= MAX_ZIP_MEMBERS:
            ctx.notes.append(f"ZIP member limit reached ({MAX_ZIP_MEMBERS}); additional entries were skipped.")
            ctx.limit_reached = True
            break
        if info.file_size > MAX_ARTIFACT_BYTES:
            ctx.notes.append(f"Skipped ZIP entry {info.filename!r}: declared size exceeds artifact limit.")
            ctx.limit_reached = True
            continue
        total_uncompressed += int(info.file_size)
        if total_uncompressed > MAX_ZIP_TOTAL_BYTES:
            ctx.notes.append(f"Skipped remaining ZIP entries: total uncompressed size limit ({MAX_ZIP_TOTAL_BYTES}) exceeded.")
            ctx.limit_reached = True
            break
        if info.compress_size > 0 and info.file_size > 16 * 1024 * 1024:
            if info.file_size / max(info.compress_size, 1) > 200:
                ctx.notes.append(f"Skipped ZIP entry {info.filename!r}: suspicious compression ratio.")
                ctx.limit_reached = True
                continue
        try:
            with archive.open(info) as stream:
                blob = stream.read(MAX_ARTIFACT_BYTES + 1)
        except (OSError, RuntimeError, ValueError, zipfile.BadZipFile, zlib.error) as exc:
            ctx.notes.append(f"Skipped unreadable ZIP entry {info.filename!r} ({type(exc).__name__}).")
            continue
        if len(blob) > MAX_ARTIFACT_BYTES:
            ctx.notes.append(f"Skipped ZIP entry {info.filename!r}: exceeds artifact size limit while reading.")
            ctx.limit_reached = True
            continue
        name = _sanitize_filename(info.filename, default=f"member_{index}.bin")
        artifact = ctx.add(
            blob,
            name,
            "zip_member",
            offset=int(info.header_offset),
            detail=source_label,
            member=info.filename,
        )
        if artifact is not None:
            extracted += 1


def extract_stage_candidates_structured(
    file_path: str,
    workspace_dir: Optional[str] = None,
) -> dict[str, Any]:
    """Extract bounded static stage candidates and IOCs from one file.

    Artifacts are written under ``workspace_dir/extracted`` (or a fresh run
    directory under ``MAL_MCP_OUTPUT_ROOT``). Returned metadata includes hashes,
    offsets, types, and provenance. Nothing is executed.
    """
    resolved_path = require_sample_file(file_path, allow_output_root=True)
    if workspace_dir:
        workspace = validate_output_path(workspace_dir)
        workspace.mkdir(parents=True, exist_ok=True)
    else:
        workspace = get_run_temp_dir("stages")
    ctx = _ExtractionContext(workspace)

    md5, sha1, sha256, size = _hash_file_all(resolved_path)
    with resolved_path.open("rb") as stream:
        scan_data = stream.read(MAX_SCAN_BYTES + 1)
    truncated_scan = len(scan_data) > MAX_SCAN_BYTES
    if truncated_scan:
        scan_data = scan_data[:MAX_SCAN_BYTES]
        ctx.notes.append(f"Embedded signature scan was limited to the first {MAX_SCAN_BYTES} bytes.")
        ctx.limit_reached = True

    file_type = _detect_file_type(scan_data, resolved_path.name)
    strings_text, strings_truncated = _extract_ascii_utf16_strings(scan_data)
    if strings_truncated:
        ctx.notes.append("Static strings extraction was bounded; review the saved evidence before assuming completeness.")
    ioc_result = _analyze_strings_for_iocs(strings_text)

    occupied_ranges: list[tuple[int, int]] = []
    root_is_zip = file_type == "zip"
    if root_is_zip:
        try:
            with zipfile.ZipFile(resolved_path) as archive:
                _extract_zip_container(archive, ctx, f"zip:{resolved_path.name}")
        except (zipfile.BadZipFile, OSError, ValueError, zlib.error) as exc:
            ctx.notes.append(f"Could not read ZIP container: {type(exc).__name__}")
            ctx.limit_reached = True
    else:
        if file_type.startswith("archive:"):
            ctx.notes.append(f"Archive type {file_type!r} was identified; automatic member extraction is not implemented.")
        _carve_embedded_payloads(scan_data, ctx, occupied_ranges)

        if file_type.startswith("pe"):
            pe = None
            try:
                pe = pefile.PE(str(resolved_path), fast_load=False)
            except Exception as exc:
                ctx.notes.append(f"PE resource/overlay parsing failed: {type(exc).__name__}")
            else:
                try:
                    overlay = pe.get_overlay()
                    overlay_offset = pe.get_overlay_data_start_offset()
                    if overlay and overlay_offset is not None and len(overlay) >= 16 and any(overlay):
                        known_at_offset = any(
                            prov.get("offset") == int(overlay_offset)
                            for artifact in ctx.artifacts
                            for prov in artifact["provenance"]
                        )
                        if not known_at_offset:
                            ctx.add(
                                overlay,
                                f"{resolved_path.stem}_overlay.bin",
                                "pe_overlay",
                                offset=int(overlay_offset),
                                detail=f"entropy={_entropy_bytes(overlay):.2f}",
                            )
                    _extract_pe_resources(pe, ctx)
                finally:
                    try:
                        pe.close()
                    except Exception:
                        pass

    return {
        "source": {
            "path": str(resolved_path),
            "name": resolved_path.name,
            "type": file_type,
            "size": size,
            "md5": md5,
            "sha1": sha1,
            "sha256": sha256,
            "entropy": round(_entropy_bytes(scan_data), 2),
            "truncated_scan": truncated_scan,
        },
        "artifacts": ctx.artifacts,
        "iocs": ioc_result["iocs"],
        "raw_urls": ioc_result["raw_urls"],
        "notes": ctx.notes,
        "workspace": str(workspace),
        "limit_reached": ctx.limit_reached,
        "_strings_text": strings_text,
    }


def _format_candidate_report(result: dict[str, Any]) -> str:
    source = result["source"]
    lines = [
        "=== Static Stage Candidate Extraction ===",
        f"Source: {source['path']}",
        f"Type: {source['type']}",
        f"Size: {source['size']} bytes",
        f"MD5: {source['md5']}",
        f"SHA1: {source['sha1']}",
        f"SHA256: {source['sha256']}",
        f"Entropy: {source['entropy']:.2f}",
        "",
        f"Extracted Artifacts: {len(result['artifacts'])}",
    ]
    for index, artifact in enumerate(result["artifacts"], start=1):
        lines.extend([
            "",
            f"[{index}] {artifact['id']}: {artifact['name']}",
            f"    Type: {artifact['type']}",
            f"    Path: {artifact['path']}",
            f"    Size: {artifact['size']} bytes | Entropy: {artifact['entropy']:.2f}",
            f"    MD5: {artifact['md5']}",
            f"    SHA1: {artifact['sha1']}",
            f"    SHA256: {artifact['sha256']}",
            "    Provenance:",
        ])
        for provenance in artifact["provenance"]:
            parts = [str(provenance.get("kind", "unknown"))]
            if "offset" in provenance:
                parts.append(f"offset=0x{int(provenance['offset']):X}")
            if provenance.get("member"):
                parts.append(f"member={provenance['member']}")
            if provenance.get("detail"):
                parts.append(f"detail={provenance['detail']}")
            lines.append("      - " + " ".join(parts))
    if not result["artifacts"]:
        lines.append("No embedded, overlay, resource, or archive stage artifacts were identified.")

    iocs = result["iocs"]
    lines.extend(["", "--- Candidate Network Indicators (Defanged, Static) ---"])
    for key, title in (("urls", "URLs"), ("domains", "Domains"), ("ipv4", "Public IPv4")):
        lines.append(f"{title}: {len(iocs.get(key, []))}")
        for value in iocs.get(key, []):
            lines.append(f"  - {value}")
    lines.extend(["", "--- Other Candidate Indicators (Static, Defanged where applicable) ---"])
    for key, title in (("commands", "Command lines"), ("file_paths", "File paths"), ("registry_keys", "Registry keys"), ("pdb_paths", "PDB paths")):
        lines.append(f"{title}: {len(iocs.get(key, []))}")
        for value in iocs.get(key, []):
            lines.append(f"  - {value}")
    if result["notes"]:
        lines.extend(["", "--- Notes / Limits ---"])
        for note in result["notes"]:
            lines.append(f"  - {note}")
    lines.append("")
    lines.append("All indicators are static candidates, not confirmed C2 or execution evidence.")
    return "\n".join(lines)


async def extract_stage_candidates(file_path: str, output_dir: str = "") -> str:
    """Statically extract embedded/overlay/ZIP/resource stage candidates and defanged IOCs."""
    try:
        result = extract_stage_candidates_structured(file_path, workspace_dir=output_dir or None)
    except (PermissionError, FileNotFoundError, ValueError) as exc:
        return f"[-] Security Refusal: {exc}"
    except Exception as exc:
        return f"[-] Stage candidate extraction failed: {exc}"
    report = _format_candidate_report(result)
    wrapped = wrap_untrusted_data(report, label="STAGE CANDIDATE EXTRACTION")
    if result["limit_reached"] or result["notes"]:
        return (
            "[!] Partial extraction: inspect notes for limits or truncated scanning.\n" + wrapped
        )
    return wrapped


# ---------------------------------------------------------------------------
# Guarded static stage retrieval
# ---------------------------------------------------------------------------

class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection to a previously validated IP while retaining TLS SNI."""

    def __init__(self, host: str, port: int, resolved: dict[str, Any], timeout: int, context: ssl.SSLContext) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._resolved = resolved
        self._ssl_context = context

    def connect(self) -> None:
        family = int(self._resolved["family"])
        socktype = int(self._resolved["socktype"])
        proto = int(self._resolved["proto"])
        sockaddr = self._resolved["sockaddr"]
        sock = socket.socket(family, socktype, proto)
        sock.settimeout(self.timeout)
        try:
            sock.connect(sockaddr)
            self.sock = self._ssl_context.wrap_socket(sock, server_hostname=self.host)
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise


def _resolve_host(host: str, port: int) -> list[Any]:
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


def _is_public_resolved_ip(ip_text: str) -> bool:
    candidate = ip_text.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return (
        ip.is_global
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_link_local
        and not ip.is_loopback
        and not ip.is_private
        and not ip.is_unspecified
    )


def _validate_fetch_url(url: str, resolver: Any = None) -> dict[str, Any]:
    """Validate an HTTPS stage URL and return a pinned public destination."""
    if not isinstance(url, str):
        raise _FetchRefusal("URL must be a string.")
    url = url.strip()
    if not url:
        raise _FetchRefusal("URL cannot be empty.")
    if len(url) > MAX_URL_LENGTH:
        raise _FetchRefusal(f"URL exceeds {MAX_URL_LENGTH} characters.")
    if any(ord(char) < 0x20 or ord(char) == 0x7F or char.isspace() for char in url):
        raise _FetchRefusal("URL contains whitespace or control characters.")
    parts = urlsplit(url)
    if parts.scheme.lower() != "https":
        raise _FetchRefusal("Only HTTPS URLs are permitted for static stage retrieval.")
    if parts.username is not None or parts.password is not None:
        raise _FetchRefusal("URLs containing credentials are forbidden.")
    raw_host = parts.hostname
    if not raw_host:
        raise _FetchRefusal("URL is missing a hostname.")
    literal_ip = None
    try:
        literal_ip = ipaddress.ip_address(raw_host.split("%", 1)[0])
        host = str(literal_ip)
    except ValueError:
        try:
            host = raw_host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise _FetchRefusal(f"Invalid hostname: {exc}") from exc
    if not host or len(host) > 253:
        raise _FetchRefusal("Invalid hostname length.")
    try:
        port = parts.port or 443
    except ValueError as exc:
        raise _FetchRefusal(f"Invalid URL port: {exc}") from exc
    if port < 1 or port > 65535:
        raise _FetchRefusal("URL port is outside the valid range.")

    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    target = path + (f"?{parts.query}" if parts.query else "")

    resolved_candidates: list[dict[str, Any]] = []
    if literal_ip is not None:
        if not _is_public_resolved_ip(str(literal_ip)):
            raise _FetchRefusal(f"URL targets non-public address: {literal_ip}")
        family = socket.AF_INET6 if literal_ip.version == 6 else socket.AF_INET
        sockaddr = (str(literal_ip), port, 0, 0) if literal_ip.version == 6 else (str(literal_ip), port)
        resolved_candidates.append({
            "family": family, "socktype": socket.SOCK_STREAM, "proto": socket.IPPROTO_TCP,
            "sockaddr": sockaddr, "ip": str(literal_ip),
        })
    else:
        try:
            infos = (resolver or _resolve_host)(host, port)
        except Exception as exc:
            raise _FetchError(f"DNS resolution failed for {host}: {type(exc).__name__}") from exc
        if not infos:
            raise _FetchError(f"DNS resolution returned no addresses for {host}.")
        for info in infos:
            try:
                family, socktype, proto, _canonname, sockaddr = info
            except (TypeError, ValueError) as exc:
                raise _FetchRefusal("DNS resolver returned an invalid address record.") from exc
            ip_text = str(sockaddr[0]).split("%", 1)[0]
            if not _is_public_resolved_ip(ip_text):
                raise _FetchRefusal(f"URL hostname {host} resolves to a non-public address: {ip_text}")
            resolved_candidates.append({
                "family": family, "socktype": socktype, "proto": proto,
                "sockaddr": sockaddr, "ip": ip_text,
            })
    # Prefer IPv4 when both families are available, while validating every result.
    chosen = next((entry for entry in resolved_candidates if entry["family"] == socket.AF_INET), resolved_candidates[0])
    return {
        "url": url,
        "host": host,
        "port": port,
        "target": target,
        "resolved": chosen,
        "resolved_ips": [entry["ip"] for entry in resolved_candidates],
    }


def _download_stage_bytes(
    url: str,
    *,
    max_bytes: int,
    timeout: int,
    max_redirects: int = MAX_REDIRECTS,
) -> dict[str, Any]:
    """Download an HTTPS stage with DNS pinning, redirect validation, and size caps."""
    current_url = url
    redirects = 0
    hops: list[str] = []
    ssl_context = ssl.create_default_context()
    while True:
        info = _validate_fetch_url(current_url)
        hops.append(info["url"])
        connection = _PinnedHTTPSConnection(
            info["host"], info["port"], info["resolved"], timeout, ssl_context,
        )
        try:
            connection.request(
                "GET",
                info["target"],
                headers={
                    "User-Agent": "mal-mcp-static-stage-fetch/1.1",
                    "Accept": "*/*",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            status = int(response.status)
            headers = {str(key).lower(): str(value) for key, value in response.getheaders()}
            if status in (301, 302, 303, 307, 308):
                location = headers.get("location", "").strip()
                if not location:
                    raise _FetchError(f"HTTP {status} redirect had no Location header.")
                if redirects >= max_redirects:
                    raise _FetchError(f"Redirect limit exceeded ({max_redirects}).")
                next_url = urljoin(info["url"], location)
                try:
                    response.read(1024)
                except Exception:
                    pass
                redirects += 1
                current_url = next_url
                continue
            if status < 200 or status >= 300:
                try:
                    response.read(1024)
                except Exception:
                    pass
                raise _FetchError(f"HTTP status {status} returned for {_defang_text(info['url'])}.")
            content_length = headers.get("content-length")
            if content_length and content_length.isdigit() and int(content_length) > max_bytes:
                raise _FetchError(f"Response Content-Length exceeds the {max_bytes} byte limit.")
            data = bytearray()
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > max_bytes:
                    raise _FetchError(f"Response exceeded the {max_bytes} byte limit.")
            if not data:
                raise _FetchError("Server returned an empty response body.")
            return {
                "content": bytes(data),
                "http_status": status,
                "final_url": info["url"],
                "redirects": redirects,
                "hops": [_defang_text(hop) for hop in hops],
                "content_type": headers.get("content-type", ""),
                "content_length": content_length or "",
            }
        finally:
            try:
                connection.close()
            except Exception:
                pass


def fetch_stage_static_structured(
    url: str,
    *,
    workspace_dir: Optional[str] = None,
    max_bytes: int = DEFAULT_FETCH_BYTES,
    timeout: int = 30,
) -> dict[str, Any]:
    """Retrieve one remote stage into quarantine for static analysis only."""
    if not feature_enabled(FETCH_FEATURE):
        return {
            "ok": False,
            "disabled": True,
            "error_kind": "disabled",
            "error": _DISABLED_FETCH_MESSAGE,
        }
    max_bytes = max(1, min(MAX_FETCH_BYTES, int(max_bytes)))
    timeout = max(1, min(120, int(timeout)))
    if workspace_dir:
        destination_dir = validate_output_path(workspace_dir)
    else:
        destination_dir = validate_output_path(get_run_temp_dir("fetch") / "fetched")
    destination_dir.mkdir(parents=True, exist_ok=True)

    try:
        response = _download_stage_bytes(url, max_bytes=max_bytes, timeout=timeout)
    except _FetchRefusal as exc:
        return {"ok": False, "error_kind": "refusal", "error": str(exc)}
    except _FetchError as exc:
        return {"ok": False, "error_kind": "failed", "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error_kind": "failed", "error": f"{type(exc).__name__}: {exc}"}

    data = response["content"]
    sha256 = _sha256_bytes(data)
    final_name = Path(urlsplit(response["final_url"]).path).name
    safe_name = _sanitize_filename(final_name, default="stage.bin")
    final_path = validate_output_path(destination_dir / f"{sha256[:12]}_{safe_name}")
    temp_path = validate_output_path(destination_dir / f".{sha256[:12]}_{os.urandom(8).hex()}.part")
    final_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with temp_path.open("xb") as stream:
            stream.write(data)
        if final_path.exists():
            temp_path.unlink(missing_ok=True)
        else:
            os.replace(temp_path, final_path)
    except OSError as exc:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
        return {"ok": False, "error_kind": "failed", "error": f"Could not save fetched stage: {exc}"}

    return {
        "ok": True,
        "url": _defang_text(response["final_url"]),
        "final_url": _defang_text(response["final_url"]),
        "http_status": response["http_status"],
        "redirects": response["redirects"],
        "hops": response["hops"],
        "content_type": response["content_type"],
        "path": str(final_path),
        "name": safe_name,
        "type": _detect_file_type(data, safe_name),
        "size": len(data),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": sha256,
        "entropy": round(_entropy_bytes(data), 2),
    }


async def fetch_stage_static(
    url: str,
    output_dir: str = "",
    max_bytes: int = DEFAULT_FETCH_BYTES,
    timeout: int = 30,
) -> str:
    """Download one HTTPS URL for static analysis only; disabled unless MAL_MCP_ENABLE_STAGE_FETCH=1."""
    if not feature_enabled(FETCH_FEATURE):
        return _DISABLED_FETCH_MESSAGE
    try:
        result = fetch_stage_static_structured(
            url,
            workspace_dir=output_dir or None,
            max_bytes=max_bytes,
            timeout=timeout,
        )
    except (PermissionError, ValueError) as exc:
        return f"[-] Security Refusal: {exc}"
    except Exception as exc:
        return f"[-] Fetch failed: {exc}"
    if not result.get("ok"):
        prefix = "[-] Security Refusal" if result.get("error_kind") == "refusal" else "[-] Fetch failed"
        return f"{prefix}: {redact_credentials(str(result.get('error', 'unknown error')))}"
    lines = [
        "=== Stage Retrieved for Static Analysis ===",
        f"Source URL: {result['url']}",
        f"Final URL: {result['final_url']}",
        f"HTTP Status: {result['http_status']}",
        f"Redirects: {result['redirects']}",
        f"Content-Type: {result['content_type'] or '(not provided)'}",
        f"Saved File: {result['path']}",
        f"Name: {result['name']}",
        f"Type: {result['type']}",
        f"Size: {result['size']} bytes",
        f"MD5: {result['md5']}",
        f"SHA1: {result['sha1']}",
        f"SHA256: {result['sha256']}",
        f"Entropy: {result['entropy']:.2f}",
        "",
        "The retrieved artifact was saved for static analysis only and was NOT executed.",
        "Next: inspect it with static tools such as extract_stage_candidates, triage_full, or multistage_static_triage.",
    ]
    return wrap_untrusted_data("\n".join(lines), label="STATIC STAGE FETCH")


# ---------------------------------------------------------------------------
# Recursive static analysis
# ---------------------------------------------------------------------------

async def _run_stage_tool(name: str, func: Any, *args: Any, **kwargs: Any) -> dict[str, str]:
    try:
        with collect_full_output():
            output = await func(*args, **kwargs)
    except Exception as exc:
        output = f"[-] {name} failed: {type(exc).__name__}: {exc}"
    return {"status": result_status(str(output)), "output": str(output)}


def _parse_signature(text: str) -> dict[str, Any]:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        match = re.match(
            r"\s*(Verified|Signing date|Publisher|Company|Description|Product|Prod version|"
            r"File version|Original Name|MachineType|Internal Name)\s*:\s*(.*)",
            line,
            re.IGNORECASE,
        )
        if match:
            fields[match.group(1).strip()] = match.group(2).strip()
    verified = fields.get("Verified", "")
    lowered = verified.lower()
    if "unsigned" in lowered or "not signed" in lowered or "no signature" in lowered:
        status = "unsigned"
    elif "signed" in lowered:
        status = "signed"
    elif verified:
        status = verified
    else:
        status = "unknown"
    summary_keys = ("Verified", "Publisher", "Company", "Signing date", "Description", "File version")
    summary = " | ".join(f"{key}: {fields[key]}" for key in summary_keys if fields.get(key))
    return {
        "status": status,
        "fields": fields,
        "summary": summary or "No signature metadata returned by sigcheck.",
    }


def _extract_capa_ttps(text: str) -> list[str]:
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


def _merge_iocs(target: dict[str, list[str]], addition: dict[str, list[str]]) -> None:
    for key, values in addition.items():
        existing = target.setdefault(key, [])
        seen = set(existing)
        for value in values:
            if value not in seen:
                existing.append(value)
                seen.add(value)
        target[key] = existing[:200]


def _matching_tokens(haystack: str, tokens: tuple[str, ...]) -> list[str]:
    return [token for token in tokens if token in haystack]


def _heuristic_behavior(
    search_text: str,
    iocs: dict[str, list[str]],
    artifacts: list[dict[str, Any]],
    capa_text: str,
) -> dict[str, Any]:
    haystack = (search_text + "\n" + capa_text).lower()
    downloader_tokens = _matching_tokens(haystack, _DOWNLOAD_TOKENS)
    downloader = list(downloader_tokens)
    if iocs.get("urls"):
        downloader.append("embedded_url")
    dropper_tokens = _matching_tokens(haystack, _DROPPER_TOKENS)
    dropper = list(dropper_tokens)
    if artifacts:
        dropper.append(f"embedded_stage_candidates:{len(artifacts)}")
    execution = _matching_tokens(haystack, _EXEC_TOKENS)
    if iocs.get("commands"):
        execution.append("embedded_command_line")
    persistence = _matching_tokens(haystack, _PERSIST_TOKENS)
    anti_analysis = _matching_tokens(haystack, _ANTI_TOKENS)
    indicators = {
        "downloader": downloader[:15],
        "dropper": dropper[:15],
        "execution": execution[:15],
        "persistence": persistence[:15],
        "anti_analysis": anti_analysis[:15],
    }
    notes: list[str] = []
    if downloader_tokens:
        notes.append("Static downloader indicators observed (network download API/command or capability tokens).")
    elif iocs.get("urls"):
        notes.append("Candidate URL(s) extracted from strings; no downloader API/command tokens were observed.")
    if artifacts:
        notes.append("Static dropper/stage indicators observed: embedded or extracted stage candidate(s) are present.")
    elif dropper_tokens:
        notes.append("File-write/dropper-related tokens observed in static strings or capability output.")
    if execution:
        notes.append("Execution-related indicators observed in static strings or capability output.")
    if persistence:
        notes.append("Persistence-related tokens observed in static strings or capability output.")
    if iocs.get("urls") or iocs.get("domains") or iocs.get("ipv4"):
        notes.append(
            f"Candidate network indicators extracted: {len(iocs.get('urls', []))} URL(s), "
            f"{len(iocs.get('domains', []))} domain(s), {len(iocs.get('ipv4', []))} public IPv4(s)."
        )
    if not notes:
        notes.append("No downloader/dropper indicators identified in the static evidence reviewed.")
    notes.append("Heuristic observations only; they do not prove intent or that the sample executed.")
    strong_role = bool(downloader_tokens or artifacts)
    return {
        "likely_role": "downloader/dropper indicators present" if strong_role else "no downloader/dropper indicators observed",
        "heuristic_indicators": indicators,
        "summary": notes,
    }


async def multistage_static_triage(
    file_path: str,
    max_depth: int = 3,
    allow_fetch: bool = False,
) -> str:
    """Recursively analyze a sample and its statically extracted stages.

    ``allow_fetch=False`` is the default. Enabling it still requires the
    ``MAL_MCP_ENABLE_STAGE_FETCH`` feature gate. No stage is ever executed.
    """
    try:
        root_path = require_sample_file(file_path, allow_output_root=True)
    except (PermissionError, FileNotFoundError, ValueError) as exc:
        return f"[-] Security Refusal: {exc}"

    max_depth = max(0, min(5, int(max_depth)))
    run_dir = get_run_temp_dir("multistage")
    stages: list[dict[str, Any]] = []
    stage_by_hash: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    gaps: list[str] = []
    notes: list[str] = []
    fetch_attempts: list[dict[str, Any]] = []
    attempted_urls: set[str] = set()
    all_urls: set[str] = set()
    fetched_ok_urls: set[str] = set()
    fetch_gap_noted = False
    queue: deque[dict[str, Any]] = deque([{
        "path": str(root_path),
        "depth": 0,
        "parent_id": None,
        "provenances": [{"kind": "root_sample"}],
        "raw_urls": [],
    }])

    def _link(parent_id: Optional[str], child_stage: dict[str, Any], provenances: list[dict[str, Any]]) -> None:
        if not parent_id:
            return
        parent = next((item for item in stages if item["stage_id"] == parent_id), None)
        if parent is None:
            return
        for provenance in provenances:
            entry = dict(provenance)
            entry["parent_stage"] = parent_id
            if entry not in child_stage["provenance"]:
                child_stage["provenance"].append(entry)
            edge = {"from": parent_id, "to": child_stage["stage_id"], "provenance": entry}
            if edge not in edges:
                edges.append(edge)
        if child_stage["stage_id"] not in parent["child_ids"]:
            parent["child_ids"].append(child_stage["stage_id"])
        if parent_id not in child_stage["parent_ids"]:
            child_stage["parent_ids"].append(parent_id)

    def _link_duplicate(item: dict[str, Any], existing: dict[str, Any]) -> None:
        _link(item.get("parent_id"), existing, item["provenances"])
        attempt = item.get("fetch_attempt")
        if attempt is not None:
            attempt["stage_id"] = existing["stage_id"]
            attempt["duplicate_of"] = existing["stage_id"]

    def _queue_candidate(parent_stage: dict[str, Any], artifact: dict[str, Any], depth: int) -> None:
        if artifact["sha256"] == parent_stage["sha256"]:
            return
        if depth > max_depth:
            return
        queue.append({
            "path": artifact["path"],
            "sha256": artifact["sha256"],
            "depth": depth,
            "parent_id": parent_stage["stage_id"],
            "provenances": [dict(provenance) for provenance in artifact["provenance"]],
            "raw_urls": [],
        })

    def _queue_fetched(parent_stage: dict[str, Any], fetched: dict[str, Any], provenance: dict[str, Any], depth: int) -> None:
        queue.append({
            "path": fetched["path"],
            "sha256": fetched["sha256"],
            "depth": depth,
            "parent_id": parent_stage["stage_id"],
            "provenances": [provenance],
            "raw_urls": [],
            "fetch_attempt": fetched.get("_attempt"),
        })

    while queue and len(stages) < MAX_STAGE_ANALYSIS_STAGES:
        item = queue.popleft()
        try:
            resolved_candidate = require_sample_file(item["path"], allow_output_root=True)
        except Exception as exc:
            gaps.append(f"Could not open queued stage {Path(item['path']).name}: {type(exc).__name__}")
            continue
        try:
            extraction = extract_stage_candidates_structured(str(resolved_candidate), workspace_dir=str(run_dir / "stages" / "extracted"))
        except Exception as exc:
            gaps.append(f"Stage extraction failed for {Path(item['path']).name}: {type(exc).__name__}")
            continue
        source = extraction["source"]
        if source["sha256"] in stage_by_hash:
            _link_duplicate(item, stage_by_hash[source["sha256"]])
            continue

        stage_id = f"S{len(stages) + 1:03d}"
        depth = int(item["depth"])
        stage_dir = run_dir / "stages" / f"{stage_id}_{source['sha256'][:8]}"
        stage_dir.mkdir(parents=True, exist_ok=True)
        is_pe = source["type"].startswith("pe")

        # Run only applicable static checks. External tools are wrapped and
        # their status is recorded without treating unavailable tools as a crash.
        die_res = await _run_stage_tool("DIE", die_analyze, str(resolved_candidate))
        yara_res = await _run_stage_tool("YARA", yara_scan, str(resolved_candidate))
        tool_outputs: dict[str, dict[str, str]] = {"DIE": die_res, "YARA": yara_res}
        if is_pe:
            sig_res = await _run_stage_tool("Signature", sigcheck_analyze, str(resolved_candidate))
            pe_res = await _run_stage_tool("PE", pe_info, str(resolved_candidate))
            entropy_res = await _run_stage_tool("Entropy", entropy_analysis, str(resolved_candidate))
            capa_res = await _run_stage_tool("CAPA", capa_analyze, str(resolved_candidate))
            floss_res = await _run_stage_tool("FLOSS", floss_extract_strings, str(resolved_candidate), min_length=6)
            tool_outputs.update({
                "Signature": sig_res, "PE": pe_res, "Entropy": entropy_res,
                "CAPA": capa_res, "FLOSS": floss_res,
            })
            signature = _parse_signature(sig_res["output"])
            signature["tool_status"] = sig_res["status"]
            capa_text = capa_res["output"]
            floss_text = floss_res["output"] if floss_res["status"] == "ok" else ""
            if floss_text:
                floss_iocs = _analyze_strings_for_iocs(floss_text)
                _merge_iocs(extraction["iocs"], floss_iocs["iocs"])
                for raw_url in floss_iocs["raw_urls"]:
                    if raw_url not in extraction["raw_urls"]:
                        extraction["raw_urls"].append(raw_url)
            search_text = (
                extraction.get("_strings_text", "") + "\n" + pe_res["output"]
                + "\n" + capa_text + "\n" + floss_text
            )
        else:
            tool_outputs.update({
                "Signature": {"status": "not_applicable", "output": "Not applicable to non-PE files."},
                "PE": {"status": "not_applicable", "output": "Not applicable to non-PE files."},
                "Entropy": {"status": "not_applicable", "output": "PE section entropy is not applicable to non-PE files."},
                "CAPA": {"status": "not_applicable", "output": "CAPA analysis was not run for this non-PE stage."},
                "FLOSS": {"status": "not_applicable", "output": "FLOSS analysis was not run for this non-PE stage."},
            })
            signature = {
                "status": "not_applicable",
                "fields": {},
                "summary": "Authenticode signature checks are not applicable to non-PE files.",
                "tool_status": "not_applicable",
            }
            capa_text = ""
            search_text = extraction.get("_strings_text", "")

        tool_statuses = {
            "extract": "partial" if extraction["limit_reached"] or extraction["notes"] else "ok",
            "die": die_res["status"],
            "yara": yara_res["status"],
            "signature": tool_outputs["Signature"]["status"],
            "pe": tool_outputs["PE"]["status"],
            "entropy": tool_outputs["Entropy"]["status"],
            "capa": tool_outputs["CAPA"]["status"],
            "floss": tool_outputs["FLOSS"]["status"],
        }
        applicable = [status for status in tool_statuses.values() if status != "not_applicable"]
        if any(status == "failed" for status in applicable):
            stage_status = "partial"
        elif any(status not in ("ok",) for status in applicable):
            stage_status = "partial"
        else:
            stage_status = "ok"
        behavior = _heuristic_behavior(search_text, extraction["iocs"], extraction["artifacts"], capa_text)
        behavior["capa_ttps"] = _extract_capa_ttps(capa_text) if is_pe else []
        behavior["capa_status"] = tool_outputs["CAPA"]["status"]
        stage_provenance: list[dict[str, Any]] = []
        for provenance in item["provenances"]:
            entry = dict(provenance)
            if item.get("parent_id"):
                entry["parent_stage"] = item["parent_id"]
            if entry not in stage_provenance:
                stage_provenance.append(entry)
        stage = {
            "stage_id": stage_id,
            "depth": depth,
            "name": source["name"],
            "path": source["path"],
            "type": source["type"],
            "size": source["size"],
            "md5": source["md5"],
            "sha1": source["sha1"],
            "sha256": source["sha256"],
            "entropy": source["entropy"],
            "status": stage_status,
            "parent_ids": [],
            "child_ids": [],
            "provenance": stage_provenance,
            "signature": signature,
            "behavior": behavior,
            "iocs": extraction["iocs"],
            "tool_statuses": tool_statuses,
            "candidates": [
                {key: value for key, value in artifact.items() if key != "path"}
                for artifact in extraction["artifacts"]
            ],
            "candidate_paths": [artifact["path"] for artifact in extraction["artifacts"]],
            "notes": list(extraction["notes"]),
        }
        stages.append(stage)
        stage_by_hash[source["sha256"]] = stage
        _link(item.get("parent_id"), stage, item["provenances"])
        attempt = item.get("fetch_attempt")
        if attempt is not None:
            attempt["stage_id"] = stage_id

        # Save bounded redacted raw evidence for this stage.
        evidence_lines = []
        for tool_name, tool_result in tool_outputs.items():
            if tool_result["status"] == "not_applicable":
                continue
            evidence_lines.append(f"--- {tool_name} [{tool_result['status']}] ---\n{tool_result['output']}")
        evidence_text = redact_credentials("\n\n".join(evidence_lines) + "\n")
        stage["evidence_path"] = ""
        try:
            evidence_path = validate_output_path(stage_dir / "evidence.txt")
            with evidence_path.open("x", encoding="utf-8", newline="") as stream:
                stream.write(evidence_text)
            stage["evidence_path"] = str(evidence_path)
        except (OSError, ValueError, RuntimeError) as exc:
            message = f"Could not save stage evidence: {type(exc).__name__}"
            stage["status"] = "partial"
            stage["notes"].append(message)
            gaps.append(f"{stage_id}: {message}")

        raw_urls: list[str] = extraction.get("raw_urls", [])
        for raw_url in raw_urls:
            all_urls.add(raw_url)
        if depth < max_depth and raw_urls:
            if not allow_fetch:
                pass
            elif not feature_enabled(FETCH_FEATURE):
                if not fetch_gap_noted:
                    gaps.append(
                        f"Stage retrieval requested but skipped: {FETCH_FEATURE} is disabled. "
                        "No external URLs were contacted."
                    )
                    fetch_gap_noted = True
            else:
                can_attempt_more = True
                for raw_url in raw_urls:
                    if raw_url in attempted_urls:
                        continue
                    if len(fetch_attempts) >= MAX_FETCH_ATTEMPTS:
                        gaps.append(f"Fetch attempt limit reached ({MAX_FETCH_ATTEMPTS}); remaining URLs were not retrieved.")
                        can_attempt_more = False
                        break
                    attempted_urls.add(raw_url)
                    attempt = {
                        "from_stage": stage_id,
                        "url": _defang_text(raw_url),
                        "status": "pending",
                    }
                    try:
                        fetched = fetch_stage_static_structured(
                            raw_url,
                            workspace_dir=str(run_dir / "fetched"),
                            max_bytes=DEFAULT_FETCH_BYTES,
                            timeout=30,
                        )
                    except Exception as exc:
                        fetched = {
                            "ok": False,
                            "error_kind": "failed",
                            "error": f"{type(exc).__name__}: {exc}",
                        }
                    if fetched.get("ok"):
                        fetched["_attempt"] = attempt
                        attempt.update({
                            "status": "ok",
                            "path": fetched["path"],
                            "sha256": fetched["sha256"],
                            "name": fetched["name"],
                            "type": fetched["type"],
                            "size": fetched["size"],
                        })
                        fetch_attempts.append(attempt)
                        fetched_ok_urls.add(raw_url)
                        provenance = {
                            "kind": "fetched_url",
                            "url": attempt["url"],
                            "detail": f"HTTP {fetched['http_status']} from {stage_id}",
                        }
                        if depth + 1 <= max_depth:
                            _queue_fetched(stage, fetched, provenance, depth + 1)
                        else:
                            gaps.append(f"Fetched stage from {stage_id} exceeded max_depth and was not analyzed.")
                    else:
                        attempt.update({
                            "status": "failed",
                            "error": redact_credentials(str(fetched.get("error", "unknown error"))),
                        })
                        fetch_attempts.append(attempt)
                        gaps.append(f"Static stage retrieval failed for {attempt['url']} from {stage_id}: {attempt['error']}")
                if not can_attempt_more:
                    pass

        # Queue embedded/extracted candidates (depth-bounded).
        if extraction["artifacts"]:
            if depth < max_depth:
                for artifact in extraction["artifacts"]:
                    _queue_candidate(stage, artifact, depth + 1)
            else:
                gaps.append(
                    f"max_depth={max_depth} reached at {stage_id}; "
                    f"{len(extraction['artifacts'])} extracted candidate(s) were not analyzed."
                )

    # At the limit, account for queued candidates without opening more files.
    skipped_hashes: set[str] = set()
    for pending in queue:
        existing = stage_by_hash.get(pending["sha256"])
        if existing is None:
            skipped_hashes.add(pending["sha256"])
        else:
            _link_duplicate(pending, existing)
    if skipped_hashes:
        count = len(skipped_hashes)
        gaps.append(
            f"Stage analysis limit reached ({MAX_STAGE_ANALYSIS_STAGES}). "
            f"Skipped {count} unique {'candidate' if count == 1 else 'candidates'}."
        )

    # Any observed URL that was not retrieved is an unresolved gap.
    unretrieved_unattempted = sorted(
        url for url in all_urls
        if url not in fetched_ok_urls and url not in attempted_urls
    )
    if unretrieved_unattempted and not allow_fetch:
        gaps.append(
            f"{len(unretrieved_unattempted)} candidate URL(s) were not retrieved because allow_fetch=False; "
            "review the defanged indicators or request guarded retrieval."
        )
    elif unretrieved_unattempted and allow_fetch:
        if not feature_enabled(FETCH_FEATURE):
            # The per-stage gap is recorded only when a stage had URLs and depth allowed fetch;
            # ensure an aggregate note exists even when depth limited visiting.
            if not any(FETCH_FEATURE in gap for gap in gaps):
                gaps.append(
                    f"Stage retrieval requested but skipped: {FETCH_FEATURE} is disabled. "
                    "No external URLs were contacted."
                )
        else:
            gaps.append(
                f"{len(unretrieved_unattempted)} candidate URL(s) were observed at the depth limit "
                "and were not retrieved."
            )

    # Aggregate indicators across all analyzed stages.
    aggregate: dict[str, set[str]] = {
        "urls": set(), "domains": set(), "ipv4": set(), "pdb_paths": set(),
        "commands": set(), "file_paths": set(), "registry_keys": set(),
    }
    for stage in stages:
        for key in aggregate:
            aggregate[key].update(stage["iocs"].get(key, []))
    aggregated_iocs = {key: sorted(values)[:200] for key, values in aggregate.items()}
    if any(len(values) > 200 for values in aggregate.values()):
        notes.append("Aggregated IOC lists were capped at 200 entries per category.")

    status = "ok"
    if not stages or stages[0]["status"] == "failed":
        status = "failed"
    elif any(stage["status"] != "ok" for stage in stages) or gaps:
        status = "partial"

    report_data: dict[str, Any] = {
        "kind": "Multi-stage static analysis",
        "status": status,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "root": str(root_path),
        "options": {"max_depth": max_depth, "allow_fetch": bool(allow_fetch)},
        "fetch_feature_enabled": feature_enabled(FETCH_FEATURE),
        "stages": stages,
        "edges": edges,
        "aggregated_iocs": aggregated_iocs,
        "fetch_attempts": fetch_attempts,
        "gaps": gaps,
        "notes": notes,
    }
    redacted_report = _redact_obj(report_data)
    json_path = validate_output_path(run_dir / "report.json")
    md_path = validate_output_path(run_dir / "report.md")
    write_failed = False
    saved_paths: list[str] = []
    try:
        with json_path.open("x", encoding="utf-8", newline="") as stream:
            stream.write(json.dumps(redacted_report, ensure_ascii=False, indent=2) + "\n")
        saved_paths.append(str(json_path))
    except (OSError, ValueError, RuntimeError) as exc:
        write_failed = True
        saved_paths.append(f"[!] Could not save report.json ({type(exc).__name__})")
    markdown = _render_multistage_markdown(redacted_report)
    try:
        with md_path.open("x", encoding="utf-8", newline="") as stream:
            stream.write(markdown + "\n")
        saved_paths.append(str(md_path))
    except (OSError, ValueError, RuntimeError) as exc:
        write_failed = True
        saved_paths.append(f"[!] Could not save report.md ({type(exc).__name__})")
    if write_failed and status == "ok":
        status = "partial"
        header_status = "partial"
    else:
        header_status = status

    header = [
        f"Report status: {header_status}",
        f"Root: {root_path}",
        f"Stages analyzed: {len(stages)} | max_depth={max_depth} | allow_fetch={bool(allow_fetch)}",
        *[f"Saved: {path}" for path in saved_paths],
    ]
    preview = wrap_untrusted_data(markdown, max_chars=24000, label="MULTISTAGE STATIC REPORT")
    return "\n".join(header + [preview])


def _redact_obj(value: Any) -> Any:
    if isinstance(value, str):
        return redact_credentials(value)
    if isinstance(value, list):
        return [_redact_obj(item) for item in value]
    if isinstance(value, dict):
        return {key: _redact_obj(item) for key, item in value.items()}
    return value


def _render_multistage_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Multi-Stage Static Analysis Report",
        "",
        f"**Report status**: `{report['status']}`",
        f"**Generated**: {report['created_utc']}",
        f"**Root sample**: `{report['root']}`",
        f"**Options**: max_depth={report['options']['max_depth']}, allow_fetch={report['options']['allow_fetch']}",
        f"**Stage retrieval feature enabled**: {report['fetch_feature_enabled']}",
        "",
        "All stages were inspected statically. No sample or retrieved artifact was executed.",
        "",
        "## Stage Tree",
    ]
    stage_by_id = {stage["stage_id"]: stage for stage in report["stages"]}
    children_by_parent: dict[str, list[dict[str, Any]]] = {sid: [] for sid in stage_by_id}
    for edge in report["edges"]:
        if edge["from"] in children_by_parent:
            children_by_parent[edge["from"]].append(edge)

    def _tree_node(stage_id: str, prefix: str = "", seen: Optional[set[str]] = None) -> None:
        seen = seen or set()
        stage = stage_by_id.get(stage_id)
        if stage is None or stage_id in seen:
            return
        seen.add(stage_id)
        lines.append(
            f"{prefix}- **{stage['stage_id']}** (depth {stage['depth']}) `{stage['name']}` "
            f"[{stage['type']}, {stage['status']}] `{stage['sha256'][:16]}...`"
        )
        for edge in children_by_parent.get(stage_id, []):
            provenance = edge["provenance"]
            parts = [str(provenance.get("kind", "edge"))]
            if "offset" in provenance:
                parts.append(f"offset=0x{int(provenance['offset']):X}")
            if provenance.get("member"):
                parts.append(f"member={provenance['member']}")
            if provenance.get("url"):
                parts.append(f"url={provenance['url']}")
            lines.append(f"{prefix}  - edge -> {edge['to']} ({' '.join(parts)})")
            if edge["to"] in stage_by_id:
                _tree_node(edge["to"], prefix + "    ", seen)

    root_stages = [stage for stage in report["stages"] if not stage["parent_ids"]]
    for root_stage in root_stages:
        _tree_node(root_stage["stage_id"])

    lines.extend(["", "## Stage Summaries"])
    for stage in report["stages"]:
        lines.extend([
            "",
            f"### {stage['stage_id']}: `{stage['name']}`",
            "",
            f"- **Path**: `{stage['path']}`",
            f"- **Type / Size / Entropy**: {stage['type']} / {stage['size']} bytes / {stage['entropy']:.2f}",
            f"- **MD5**: `{stage['md5']}`",
            f"- **SHA1**: `{stage['sha1']}`",
            f"- **SHA256**: `{stage['sha256']}`",
            f"- **Depth / Status**: {stage['depth']} / `{stage['status']}`",
            "- **Tools**: " + ", ".join(f"{name}={status}" for name, status in stage["tool_statuses"].items()),
            f"- **Signature**: `{stage['signature'].get('status', 'unknown')}` — {stage['signature'].get('summary', '')}",
        ])
        behavior = stage["behavior"]
        lines.append("- **Behavior summary (heuristic)**:")
        for note in behavior.get("summary", []):
            lines.append(f"  - {note}")
        if behavior.get("capa_ttps"):
            lines.append("- **CAPA ATT&CK/MBC techniques**:")
            for ttp in behavior["capa_ttps"]:
                lines.append(f"  - {ttp}")
        indicators = behavior.get("heuristic_indicators", {})
        for key in ("downloader", "dropper", "execution", "persistence", "anti_analysis"):
            values = indicators.get(key) or []
            lines.append(f"- **{key.replace('_', ' ').title()} tokens**: {', '.join(values) if values else 'none identified'}")
        iocs = stage["iocs"]
        lines.append("- **Static IOC candidates (defanged)**:")
        for key in ("urls", "domains", "ipv4", "commands", "file_paths", "registry_keys", "pdb_paths"):
            values = iocs.get(key) or []
            if values:
                lines.append(f"  - **{key.replace('_', ' ')}** ({len(values)}):")
                for value in values[:25]:
                    lines.append(f"    - `{value}`")
                if len(values) > 25:
                    lines.append(f"    - ... {len(values) - 25} more")
            else:
                lines.append(f"  - **{key.replace('_', ' ')}**: none")
        if stage["candidates"]:
            lines.append(f"- **Extracted candidates**: {len(stage['candidates'])}")
            for candidate in stage["candidates"]:
                prov = candidate["provenance"][0] if candidate["provenance"] else {}
                lines.append(
                    f"  - `{candidate['id']}` {candidate['name']} ({candidate['type']}, {candidate['size']} bytes) "
                    f"via {prov.get('kind', 'unknown')}"
                    + (f" offset=0x{int(prov['offset']):X}" if "offset" in prov else "")
                )
        else:
            lines.append("- **Extracted candidates**: none")
        if stage.get("evidence_path"):
            lines.append(f"- **Raw redacted evidence**: `{stage['evidence_path']}`")
        if stage["notes"]:
            lines.append("- **Notes/limits**:")
            for note in stage["notes"]:
                lines.append(f"  - {note}")

    lines.extend(["", "## Aggregated IOCs (Static Candidates, Defanged)"])
    for key in ("urls", "domains", "ipv4", "commands", "file_paths", "registry_keys", "pdb_paths"):
        values = report["aggregated_iocs"].get(key) or []
        lines.append(f"### {key.replace('_', ' ').title()} ({len(values)})")
        if values:
            for value in values:
                lines.append(f"- `{value}`")
        else:
            lines.append("- none")
        lines.append("")
    lines.extend(["## Stage Retrieval Attempts"])
    if report["fetch_attempts"]:
        for attempt in report["fetch_attempts"]:
            lines.append(
                f"- `{attempt.get('url', '')}` from {attempt.get('from_stage', '?')}: "
                f"{attempt.get('status', 'unknown')}"
                + (f" -> {attempt.get('stage_id')}" if attempt.get("stage_id") else "")
                + (f" (error: {attempt.get('error')})" if attempt.get("error") else "")
            )
    else:
        lines.append("- No external retrieval attempts were made.")
    lines.extend(["", "## Unresolved Gaps and Notes"])
    if report["gaps"]:
        for gap in report["gaps"]:
            lines.append(f"- {gap}")
    else:
        lines.append("- No unresolved gaps recorded.")
    for note in report["notes"]:
        lines.append(f"- Note: {note}")
    lines.append("")
    lines.append("All sample-derived strings, URLs, commands, and reports are untrusted evidence.")
    return "\n".join(lines)
