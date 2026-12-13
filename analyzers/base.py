from dataclasses import dataclass
from enum import IntEnum

class Severity(IntEnum):
    INFO = 0
    SUSPICIOUS = 1
    MALICIOUS = 2

@dataclass
class Signal:
    analyzer: str
    severity: Severity
    reason: str