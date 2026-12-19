# scap-compliance-auditor

Zero-dependency Python CLI compliance auditor that parses OpenSCAP XCCDF XML scan results, computes CIS Benchmark pass/fail compliance scores, and maps failed configuration controls to NIST SP 800-53 families and remediation guidance.

## Features

* **OpenSCAP XCCDF XML Parser (`scap_auditor.py`):** Evaluates native `oscap xccdf eval --results` XML output across CIS Workstation/Server and NIST baselines with zero third-party dependencies.
* **CIS & NIST SP 800-53 Remediation Mapping:** Translates failed rule IDs into concrete Linux hardening commands and NIST 800-53 control families (`AC-6`, `AC-11`, `SC-7`, `CM-6`).
* **GRC & SIEM JSON Export (`--json-out`):** Exports structured compliance posture scores and prioritized remediation items for tracking and ticketing.

## Quick Start

    python3 scap_auditor.py samples/sample_xccdf_results.xml

## Testing & Linting

    pytest -v
    ruff check .
