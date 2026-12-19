from pathlib import Path

from scap_auditor import DEFAULT_SAMPLE, audit_xccdf


def test_audit_sample_xccdf_calculates_score_and_remediation():
    report = audit_xccdf(DEFAULT_SAMPLE)
    assert report["target_host"] == "fedora-workstation"
    assert report["summary"]["pass"] == 2
    assert report["summary"]["fail"] == 3
    assert report["compliance_score_pct"] == 40.0
    assert report["failed_controls"][0]["nist_800_53"] == "IA-2 / AC-6(2)"

def test_audit_handles_custom_xml(tmp_path: Path):
    xml = tmp_path / "custom.xml"
    xml.write_text(
        '<TestResult xmlns="http://nist.gov"><target>srv01</target><rule-result idref="xccdf_org.ssgproject.content_rule_test_ok" severity="high"><result>pass</result></rule-result></TestResult>',
        encoding="utf-8",
    )
    report = audit_xccdf(xml)
    assert report["compliance_score_pct"] == 100.0
    assert report["failed_count"] == 0
