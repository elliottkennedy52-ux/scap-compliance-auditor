#!/usr/bin/env python3
"""Zero-dependency OpenSCAP XCCDF XML Compliance Auditor & CIS/NIST Remediation CLI."""

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_SAMPLE = BASE_DIR / "samples" / "sample_xccdf_results.xml"

REMEDIATION_CATALOG = {
    "sshd_disable_root_login": {
        "nist_control": "IA-2 / AC-6(2)",
        "remediation": "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload sshd",
    },
    "accounts_tmout": {
        "nist_control": "AC-11 / AC-12",
        "remediation": "Configure 'TMOUT=900' and 'readonly TMOUT; export TMOUT' in /etc/profile.d/tmout.sh",
    },
    "sysctl_net_ipv4_conf_all_rp_filter": {
        "nist_control": "SC-7",
        "remediation": "Set 'net.ipv4.conf.all.rp_filter = 1' in /etc/sysctl.d/99-cis.conf and run sysctl --system",
    },
    "banner_etc_motd": {
        "nist_control": "AC-8",
        "remediation": "Populate /etc/motd with authorized-use security banner text",
    },
    "coredump_disable_storage": {
        "nist_control": "SC-28 / SI-11",
        "remediation": "Set 'Storage=none' in /etc/systemd/coredump.conf.d/disable.conf",
    },
}

def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag

def audit_xccdf(xml_path: Path) -> dict:
    tree = ET.parse(xml_path)
    root = tree.getroot()

    target = "unknown-host"
    counts: Counter[str] = Counter()
    failed_controls = []

    for el in root.iter():
        local = _strip_ns(el.tag)
        if local == "target" and el.text:
            target = el.text.strip()
        elif local == "rule-result":
            idref = el.attrib.get("idref", "")
            short_id = idref.replace("xccdf_org.ssgproject.content_rule_", "")
            severity = el.attrib.get("severity", "medium").upper()
            res_text = "unknown"
            for child in el:
                if _strip_ns(child.tag) == "result" and child.text:
                    res_text = child.text.strip().lower()
                    break
            counts[res_text] += 1
            if res_text == "fail":
                meta = REMEDIATION_CATALOG.get(
                    short_id,
                    {
                        "nist_control": "CM-6 (Configuration Settings)",
                        "remediation": f"Review OpenSCAP XCCDF remediation snippet for rule '{short_id}'",
                    },
                )
                failed_controls.append(
                    {
                        "rule_id": short_id,
                        "severity": severity,
                        "nist_800_53": meta["nist_control"],
                        "remediation": meta["remediation"],
                    }
                )

    evaluated = counts["pass"] + counts["fail"]
    score_pct = round((counts["pass"] / evaluated) * 100, 1) if evaluated else 0.0

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "source_file": str(xml_path),
        "target_host": target,
        "compliance_score_pct": score_pct,
        "summary": dict(counts),
        "failed_count": len(failed_controls),
        "failed_controls": failed_controls,
    }

def main() -> None:
    parser = argparse.ArgumentParser(description="OpenSCAP XCCDF XML Compliance Auditor & CIS/NIST Remediation CLI")
    parser.add_argument("xml_file", nargs="?", default=str(DEFAULT_SAMPLE), help="Path to OpenSCAP --results XML file")
    parser.add_argument("--json-out", help="Optional path to write SIEM/GRC JSON compliance report")
    parser.add_argument("--limit", type=int, default=15, help="Max failed controls to display in CLI summary")
    args = parser.parse_args()

    xml_path = Path(args.xml_file)
    if not xml_path.is_file():
        print(f"[!] XCCDF XML file not found: {xml_path}", file=sys.stderr)
        sys.exit(2)

    report = audit_xccdf(xml_path)
    print(f"=== OPENSCAP CIS / NIST 800-53 COMPLIANCE AUDIT | TARGET: {report['target_host']} ===")
    print(f"Compliance Score: {report['compliance_score_pct']}% | Summary: {report['summary']}\n")
    for item in report["failed_controls"][: args.limit]:
        print(f"[{item['severity']}] {item['rule_id']} (NIST {item['nist_800_53']})")
        print(f"   -> Remediation: {item['remediation']}")

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\n[+] JSON compliance report written to {args.json_out}")

if __name__ == "__main__":
    main()
