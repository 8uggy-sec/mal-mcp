"""Bounded file classification for static analysis. Paths must be validated by the caller."""

from pathlib import Path


SCRIPT_EXTENSIONS = {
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


def is_probably_text(data: bytes) -> bool:
    sample = data[:8192]
    if not sample:
        return False
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = sample.decode("utf-16", errors="replace")
    elif b"\x00" in sample:
        return False
    else:
        try:
            text = sample.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = sample.decode("latin-1")
    return bool(text) and sum(c.isprintable() or c in "\r\n\t" for c in text) / len(text) >= 0.85


def text_script_type(path: Path) -> str | None:
    """Require both a recognized extension and text. Binary signatures take precedence."""
    kind = SCRIPT_EXTENSIONS.get(path.suffix.lower())
    if not kind:
        return None
    with path.open("rb") as stream:
        prefix = stream.read(8192)
    if prefix.startswith((b"MZ", b"\x7fELF", b"%PDF-", b"PK\x03\x04")):
        return None
    return kind if is_probably_text(prefix) else None
