import pytest

from cyber_analysis.threat_intel import LocalThreatIntelProvider


def test_local_threat_intel_no_static_allowlist(tmp_path):
    """1 & 4. Verify zero hardcoded/static allowlist trust is applied."""
    allow_file = tmp_path / "allow.txt"
    block_file = tmp_path / "block.txt"

    allow_file.write_text("alpha.example.com\nbeta.example.org\n")
    block_file.write_text("malicious.example.test\n")

    provider = LocalThreatIntelProvider(
        allowlist_path=allow_file,
        blocklist_path=block_file,
        enable_external_feeds=False,
    )

    res1 = provider.lookup_domain("alpha.example.com")
    assert res1.available is True
    assert res1.data["is_allowlisted"] is False
    assert res1.data["is_blocked"] is False
    assert all(sig.type != "allowlisted_domain" for sig in res1.signals)

    res2 = provider.lookup_domain("sub.beta.example.org")
    assert res2.data["is_allowlisted"] is False


def test_local_threat_intel_blocklist_match(tmp_path):
    """1, 2, 10. Test exact and domain-boundary blocklist matching."""
    allow_file = tmp_path / "allow.txt"
    block_file = tmp_path / "block.txt"

    allow_file.write_text("")
    block_file.write_text("malicious.example.test\nphish-sim.example.invalid\n")

    provider = LocalThreatIntelProvider(allowlist_path=allow_file, blocklist_path=block_file)

    res1 = provider.lookup_domain("malicious.example.test")
    assert res1.available is True
    assert res1.data["is_blocked"] is True
    assert len(res1.signals) == 1
    assert res1.signals[0].type == "known_malicious_match"
    assert res1.signals[0].severity == "critical"

    res2 = provider.lookup_domain("notmalicious.example.test")
    assert res2.data["is_blocked"] is False


def test_local_threat_intel_no_match(tmp_path):
    """3. Test lookup with no match in allowlist or blocklist."""
    allow_file = tmp_path / "allow.txt"
    block_file = tmp_path / "block.txt"
    allow_file.write_text("alpha.example.com\n")
    block_file.write_text("bad.example.invalid\n")

    provider = LocalThreatIntelProvider(allowlist_path=allow_file, blocklist_path=block_file, enable_external_feeds=False)
    res = provider.lookup_domain("unknown-domain-1234.example.org")

    assert res.available is True
    assert res.data["matched"] is False
    assert len(res.signals) == 0


def test_local_threat_intel_lookup_url(tmp_path):
    """Test lookup_url method extracts hostname correctly."""
    allow_file = tmp_path / "allow.txt"
    block_file = tmp_path / "block.txt"
    block_file.write_text("bad-entity.example.invalid\n")

    provider = LocalThreatIntelProvider(allowlist_path=allow_file, blocklist_path=block_file, enable_external_feeds=False)
    res = provider.lookup_url("http://bad-entity.example.invalid/login/credential.php?user=123")

    assert res.available is True
    assert res.data["is_blocked"] is True
    assert len(res.signals) == 1
    assert res.signals[0].type == "known_malicious_match"


def test_official_restricted_domains():
    """Test recognition and informational telemetry for non-publicly purchasable official TLDs."""
    provider = LocalThreatIntelProvider(enable_external_feeds=False)

    test_cases = [
        ("agency.gov", "gov", "Government"),
        ("unit.mil", "mil", "Military"),
        ("treaty.int", "int", "International Organization"),
        ("college.edu", "edu", "Education"),
        ("ministry.gob", "gob", "Government"),
        ("precinct.police", "police", "Law Enforcement"),
        ("institution.bank", "bank", "Banking"),
        ("carrier.insurance", "insurance", "Insurance"),
        ("gov.uk", "gov.uk", "Government"),
        ("service.gov.in", "gov.in", "Government"),
        ("institute.edu.au", "edu.au", "Education"),
        ("academy.ac.uk", "ac.uk", "Education"),
        ("police.uk", "police.uk", "Law Enforcement"),
        ("campus.ac.in", "ac.in", "Education"),
        ("ministry.go.jp", "go.jp", "Government"),
        ("agency.gv.at", "gv.at", "Government"),
        ("court.jus.br", "jus.br", "Government"),
        ("customs.go.kr", "go.kr", "Government"),
    ]

    for domain_or_url, expected_tld_part, expected_category in test_cases:
        res = provider.lookup_url(f"https://{domain_or_url}/verify-account-security")
        assert res.available is True
        assert res.data["is_official_domain"] is True
        assert res.data["official_info"] is not None
        assert expected_category in res.data["official_info"]["category"]
        assert any(sig.type == "official_restricted_domain" for sig in res.signals)

    for public_domain in ("example.london", "example.pro", "example.com"):
        res = provider.lookup_url(f"https://{public_domain}")
        assert res.data["is_official_domain"] is False
