import pytest

T = "vinhcompany.com.vn"
LE = "C=US, O=Let's Encrypt, CN=R10"
TY = "TYPOSQUATTING_DETECTED"
SIM = "SIMILAR_DOMAIN"
UI = "UNAPPROVED_ISSUER"
EV = "EXCESSIVE_VALIDITY"
IV = "INVALID_VALIDITY_DATA"
SP = "SAN_POLICY_VIOLATION"
CYRILLIC_LABEL = "vіnhcompany"


def rules_of(detector, san, issuer=LE, days=90):
    cert = {"san": san, "issuer": issuer}
    if days is not None:
        cert["validity_days"] = days
    return sorted(a["rule"] for a in detector.analyze_certificate(cert)["alerts"])


@pytest.mark.parametrize("domain,expected", [
    ("v1nhcompany.com.vn", [TY]), ("vinhcornpany.com.vn", [TY]), ("vinhcompany.com", [TY]),
    ("vinhcompany.net.vn", [TY]), ("vinhcompany-login.com", [TY]), ("login-vinhcompany.com.vn", [TY]),
    ("v1nhcompany-secure.net", [TY]), ("vinhcompany.com.vn.evil.io", [TY]),
    ("a.b.vinhcompany.com.vn.evil.io", [TY]), ("secure.login.v1nhcompany.com.vn", [TY]),
    (CYRILLIC_LABEL + ".com.vn", [TY]), (CYRILLIC_LABEL.encode("idna").decode() + ".com.vn", [TY]),
    ("vinhconpany.com.vn", [TY]), ("vinhcopany.com.vn", [TY]), ("vinhcoompany.com.vn", [TY]),
    ("vinhcompnay.com.vn", [TY]), ("minhcompany.com.vn", [SIM]), ("vinacompany.com.vn", [SIM]),
    ("thinhcompany.com.vn", [SIM]), ("vietcompany.com.vn", []), ("example.org", []),
    ("10.0.0.1", []), ("xn--a-.com.vn", []), ("", []),
])
def test_lookalike_domains(detector, domain, expected):
    assert rules_of(detector, [domain]) == expected


@pytest.mark.parametrize("issuer,expected", [
    ("Not Let's Encrypt Fake CA", [UI]), ("C=US, O=Fake Let's Encrypt, CN=R10", [UI]),
    ("C=US, OU=Let's Encrypt, O=Rogue", [UI]), ("O=Rogue, CN=Let's Encrypt", [UI]), ("", [UI]),
    ("Let's Encrypt", []), ("C=US, O=Google Trust Services, CN=WR2", []),
    ("CN=R10,O=Let's Encrypt,C=US", []), ("c=US, o=LET'S ENCRYPT, cn=R10", []),
])
def test_issuer_whitelist(detector, issuer, expected):
    assert rules_of(detector, ["a." + T], issuer=issuer) == expected


@pytest.mark.parametrize("days,expected", [
    (199, []), (200, []), (201, [EV]), (None, [IV]), ("90", [IV]), (0, [IV]), (True, [IV]),
])
def test_validity(detector, days, expected):
    assert rules_of(detector, [T], days=days) == expected


@pytest.mark.parametrize("not_before,days,expected", [
    ("2026-03-14T23:59:59+00:00", 398, []), ("2026-03-14T23:59:59+00:00", 399, [EV]),
    ("2026-03-15T00:00:00+00:00", 200, []), ("2026-03-15T00:00:00+00:00", 201, [EV]),
    ("2027-03-15T00:00:00+00:00", 100, []), ("2027-03-15T00:00:00+00:00", 101, [EV]),
    ("2029-03-15T00:00:00+00:00", 48, [EV]),
])
def test_validity_limit_follows_issuance_date(detector, not_before, days, expected):
    cert = {"san": [T], "issuer": LE, "validity_days": days, "not_before": not_before}
    assert sorted(a["rule"] for a in detector.analyze_certificate(cert)["alerts"]) == expected


def test_certificate_rules_fire_once(detector):
    assert rules_of(detector, [T, "a." + T, "b." + T], issuer="Rogue", days=500) == sorted([UI, EV])


def test_lookalikes_grouped_by_registrable_domain(detector):
    assert rules_of(detector, ["www.v1nhcompany.com.vn", "v1nhcompany.com.vn", "*.v1nhcompany.com.vn"]) == [TY]


def test_normalization(detector):
    assert rules_of(detector, ["VINHCOMPANY.COM.VN."]) == []
    assert detector.normalize_san([" *.A.Com ", "a.com", ""]) == ["a.com"]


@pytest.mark.parametrize("san,expected", [
    ("*." + T, []), ("*.*." + T, [SP]), ("a*." + T, [SP]), ("-bad." + T, [SP]),
    ("_dmarc." + T, [SP]), ("a" * 64 + "." + T, [SP]),
])
def test_san_policy_format(detector, san, expected):
    assert rules_of(detector, [san]) == expected


def test_san_policy_known_subdomains(make_detector):
    detector = make_detector(known_subdomains=["www", "api"])
    assert rules_of(detector, ["www." + T, T, "*." + T]) == []
    assert rules_of(detector, ["backdoor." + T]) == [SP]


def test_short_brand_avoids_random_matches(make_detector):
    detector = make_detector(target_domain="acb.com.vn")
    assert rules_of(detector, ["cb043a2d-1b27-44fa-8ef8-a00cee9aacb2.canary.aws.dev"]) == []
    assert rules_of(detector, ["rvacb8.9823.gamma.aws.dev"]) == []
    for domain in ("acb-login.com", "acblogin.com", "secureacb.net", "acb.evil.io", "acb.net"):
        assert rules_of(detector, [domain]) == [TY]


def test_allowlist_matches_registrable_domain_only(make_detector):
    detector = make_detector(target_domain="google.com", allowed_domains=["googleapis.com"])
    assert rules_of(detector, ["x.rep.googleapis.com"]) == []
    assert rules_of(detector, ["googleapis.com.evil.io"]) == [TY]
    assert rules_of(detector, ["goog1eapis.com"]) == [TY]


def test_common_typo_on_short_name(make_detector):
    detector = make_detector(target_domain="google.com")
    assert rules_of(detector, ["goofle.com"]) == [TY]


def test_ablation_disables_technique(make_detector):
    detector = make_detector(rules={"disabled_techniques": ["combosquatting"]})
    assert rules_of(detector, ["vinhcompany-login.com"]) == []
