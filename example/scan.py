import sys
from analyzers import filetype, clam, pdf
from analyzers.hashing import sha256_file
from analyzers.base import Severity

ANALYZERS = [filetype.analyze, clam.analyze, pdf.analyze]

def scan(path: str) -> dict:
    signals = []
    for analyze in ANALYZERS:
        signals.extend(analyze(path))

    worst = max((s.severity for s in signals), default=Severity.INFO)
    verdict = {Severity.INFO: "NO THREATS FOUND",
               Severity.SUSPICIOUS: "SUSPICIOUS",
               Severity.MALICIOUS: "DANGEROUS"}[worst]
    return {"sha256": sha256_file(path), "verdict": verdict, "signals": signals}

if __name__ == "__main__":
    r = scan(sys.argv[1])
    print(f"SHA256:  {r['sha256']}\nVerdict: {r['verdict']}")
    for s in r["signals"]:
        print(f" - [{s.severity.name}] {s.analyzer}: {s.reason}")