# ScamScan

A file safety scanner that checks whether a file is malicious or being used
to scam someone, before you open it.

Most "is this file safe?" checks only look at the file extension. ScamScan
instead inspects the actual file content, since scammers commonly disguise
executables as PDFs, invoices, or images.

## What it does

- **Antivirus scanning** via ClamAV, for known malware signatures
- **File type verification** — compares the file's real content (magic bytes)
  against its claimed extension, catching disguised executables and
  double-extension tricks (`invoice.pdf.exe`)
- **PDF content analysis** — flags embedded JavaScript, auto-run actions,
  and launch commands inside PDFs
- **Severity scoring** — combines all findings into one verdict
  (Safe / Suspicious / Dangerous) with human-readable reasons

## Why

Built as a learning project to practice designing backend systems that are
performant, scalable, and solid — not just "code that works once." Each
detector is a plugin with a shared interface, so new checks (APK analysis,
URL/QR reputation checks, archive scanning) can be added without touching
the core logic.

## Status

Milestone 1 complete: CLI tool with hashing, file-type, ClamAV, and PDF
analyzers. Next: FastAPI + PostgreSQL backend for file uploads and
persistent scan history.

## Stack

Python · ClamAV (Docker) · (planned: FastAPI, PostgreSQL, Redis)

## ⚠️ Disclaimer

This is a learning project and a supplementary check, not a replacement
for a full antivirus product. Always keep a real antivirus running.