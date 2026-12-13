import os
from .base import Signal, Severity

MAGIC = {
    b"MZ": "exe",
    b"%PDF": "pdf",
    b"PK\x03\x04": "zip",
    b"\xff\xd8\xff": "jpg",
    b"\x89PNG": "png",
}

DANGEROUS = {"exe", "scr", "bat", "cmd", "js", "vbs", "apk", "jar", "msi"}

def detect_type(path: str) -> str | None:
    with open(path, "rb") as f:
        head = f.read(8)
    for magic, kind in MAGIC.items():
        if head.startswith(magic):
            return kind
    return None

def analyze(path: str) -> list[Signal]:
    signals = []
    name = os.path.basename(path).lower()
    parts = name.split(".")
    ext = parts[-1] if len(parts) > 1 else ""
    real = detect_type(path)

    if real == "exe" and ext != "exe":
        signals.append(Signal("filetype", Severity.MALICIOUS,
            f"File is named .{ext} but is actually a Windows executable"))
    if len(parts) > 2 and parts[-1] in DANGEROUS and parts[-2] in {"pdf", "doc", "docx", "jpg", "png", "xlsx"}:
        signals.append(Signal("filetype", Severity.SUSPICIOUS,
            f"Double extension (.{parts[-2]}.{parts[-1]}), a classic trick to disguise executables"))
    if ext == "apk":
        signals.append(Signal("filetype", Severity.SUSPICIOUS,
            "APK files sent in chats are a common scam vector, only install from official stores"))
    return signals