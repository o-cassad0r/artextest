import json

from parsers import parse_burp_xml, parse_nmap_xml, parse_nuclei_jsonl
from scope import ScopePolicy


def test_parse_nuclei_jsonl_filters_scope(tmp_path):
    f = tmp_path / "nuclei.jsonl"
    rows = [
        {
            "template-id": "exposed-admin",
            "info": {
                "name": "Painel Admin",
                "severity": "high",
                "classification": {"cwe-id": ["CWE-284"]},
            },
            "matched-at": "http://10.10.10.20/admin",
        },
        {
            "template-id": "out-of-scope",
            "info": {"name": "Fora", "severity": "critical"},
            "matched-at": "http://192.168.1.50/login",
        },
    ]
    f.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")

    findings, skipped = parse_nuclei_jsonl(f, ScopePolicy(allowed_cidrs=["10.10.10.0/24"]))
    assert len(findings) == 1
    assert skipped == 1
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["cwe"] == "CWE-284"


def test_parse_nmap_xml_filters_down_and_out_of_scope(tmp_path):
    f = tmp_path / "nmap.xml"
    f.write_text(
        """<nmaprun>
        <host><status state="up"/><address addr="10.10.10.20" addrtype="ipv4"/>
            <ports>
                <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds" product="Samba" version="4.17"/></port>
                <port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port>
            </ports>
        </host>
        <host><status state="down"/><address addr="10.10.10.21" addrtype="ipv4"/></host>
        <host><status state="up"/><address addr="8.8.8.8" addrtype="ipv4"/>
            <ports><port protocol="tcp" portid="53"><state state="open"/><service name="domain"/></port></ports>
        </host>
        </nmaprun>""",
        encoding="utf-8",
    )
    findings, skipped = parse_nmap_xml(f, ScopePolicy(allowed_cidrs=["10.10.10.0/24"]))
    assert len(findings) == 1
    assert skipped == 1
    assert findings[0]["target"] == "10.10.10.20:445"
    assert "Samba 4.17" in findings[0]["title"]


def test_parse_burp_xml_filters_domain_scope(tmp_path):
    f = tmp_path / "burp.xml"
    f.write_text(
        """<issues>
        <issue>
            <name>SQL Injection</name>
            <host>https://api.alvo.local</host>
            <path>/v1/users</path>
            <severity>High</severity>
        </issue>
        <issue>
            <name>External Leak</name>
            <host>https://terceiro.com</host>
            <path>/</path>
            <severity>Medium</severity>
        </issue>
        </issues>""",
        encoding="utf-8",
    )
    findings, skipped = parse_burp_xml(f, ScopePolicy(allowed_cidrs=[], allowed_domains=["alvo.local"]))
    assert len(findings) == 1
    assert skipped == 1
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["target"] == "https://api.alvo.local/v1/users"
