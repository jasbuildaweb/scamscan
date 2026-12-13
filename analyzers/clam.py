import clamd
from .base import Signal, Severity

def analyze(path: str) -> list[Signal]:
    try:
        cd = clamd.ClamdNetworkSocket(host="localhost", port=3310)
        with open(path, "rb") as f:
            result = cd.instream(f)
        status, name = result["stream"]
        if status == "FOUND":
            return [Signal("clamav", Severity.MALICIOUS, f"ClamAV detected: {name}")]
        return []
    except Exception as e:
        return [Signal("clamav", Severity.INFO, f"ClamAV unavailable: {e}")]