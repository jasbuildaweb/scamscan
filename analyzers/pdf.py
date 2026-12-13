from .base import Signal, Severity

SUSPICIOUS_MARKERS = {
    b"/JavaScript": "contains embedded JavaScript, which can run code when the PDF is opened",
    b"/JS": "contains a JavaScript action",
    b"/Launch": "contains a Launch action, which can run an external program or command",
    b"/OpenAction": "has an automatic action that triggers as soon as the PDF opens",
}

def analyze(path: str) -> list[Signal]:
    signals = []

    with open(path, "rb") as f:
        data = f.read()

    if not data.startswith(b"%PDF"):
        return signals  # not actually a PDF, filetype.py already handles mismatches

    for marker, explanation in SUSPICIOUS_MARKERS.items():
        if marker in data:
            signals.append(Signal(
                "pdf",
                Severity.SUSPICIOUS,
                f"PDF {explanation}"
            ))

    return signals