import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from baseline_detector import BaselineDetector, EditDistanceBaseline, KeywordBaseline
from ct_log_reader import CTLogReader, load_active_logs, parse_entry
from main_pipeline import CTPipelineManager

KEY = ec.generate_private_key(ec.SECP256R1())
START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def make_der(san=("vinhcompany.com.vn",), days=90, org="Let's Encrypt", serial=7):
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
                      x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(KEY.public_key())
               .serial_number(serial).not_valid_before(START)
               .not_valid_after(START + timedelta(days=days) - timedelta(seconds=1)))
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in san]), False)
    return builder.sign(KEY, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def entry(der, entry_type=0):
    ts = (1_700_000_000_000).to_bytes(8, "big")
    head = b"\x00\x00" + ts + entry_type.to_bytes(2, "big")
    if entry_type == 0:
        leaf = head + len(der).to_bytes(3, "big") + der + b"\x00\x00"
        extra = b""
    else:
        leaf = head + b"\x00" * 32 + b"\x00\x00\x01\x00\x00\x00"
        extra = len(der).to_bytes(3, "big") + der
    return {"leaf_input": base64.b64encode(leaf).decode(), "extra_data": base64.b64encode(extra).decode()}


@pytest.mark.parametrize("entry_type,label", [(0, "cert"), (1, "precert")])
def test_parse_entry(entry_type, label):
    cert = parse_entry(entry(make_der(san=("a.example", "b.example")), entry_type))
    assert cert["san"] == ["a.example", "b.example"]
    assert cert["validity_days"] == 90
    assert cert["not_before"].startswith("2026-01-01")
    assert cert["entry_type"] == label
    assert cert["ct_timestamp_ms"] == 1_700_000_000_000
    assert "O=Let's Encrypt" in cert["issuer"]


def test_parse_falls_back_to_common_name():
    assert parse_entry(entry(make_der(san=())))["san"] == ["Test CA"]


@pytest.mark.parametrize("bad", [
    {"leaf_input": "", "extra_data": ""},
    {"leaf_input": "not-base64!!", "extra_data": ""},
    {"leaf_input": base64.b64encode(b"\x01" * 40).decode(), "extra_data": ""},
    {"leaf_input": base64.b64encode(b"\x00\x00" + b"\x00" * 8 + b"\x00\x07" + b"\x00" * 9).decode(), "extra_data": ""},
    {"leaf_input": base64.b64encode(b"\x00\x00" + b"\x00" * 8 + b"\x00\x00\x00\x00\x05junk").decode(), "extra_data": ""},
])
def test_parse_rejects_malformed_entries(bad):
    with pytest.raises(Exception):
        parse_entry(bad)


def test_load_active_logs_filters_state_and_interval(tmp_path):
    log = lambda name, state, start, end: {
        "description": name, "url": f"https://{name}/", "state": {state: {}},
        "temporal_interval": {"start_inclusive": start, "end_exclusive": end}}
    data = {"operators": [{"logs": [
        log("now", "usable", "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z"),
        log("future", "usable", "2027-01-01T00:00:00Z", "2028-01-01T00:00:00Z"),
        log("retired", "retired", "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z"),
    ]}]}
    path = tmp_path / "list.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    now = datetime(2026, 6, 1, tzinfo=timezone.utc)
    assert [l["description"] for l in load_active_logs(str(path), now)] == ["now"]


def test_reader_dedups_skips_bad_entries_and_saves_checkpoint(tmp_path):
    checkpoint = tmp_path / "cp.json"
    log = {"description": "L", "url": "https://l/"}
    reader = CTLogReader([], checkpoint_path=str(checkpoint))
    good = entry(make_der(serial=1))
    for index, item in enumerate([good, entry(make_der(serial=1), 1), {"leaf_input": "", "extra_data": ""},
                                  entry(make_der(serial=2))]):
        reader.queue.put((log, 100 + index, item, 0.0))

    certs = list(reader.iter_certificates(duration=1.2))

    assert [c["serial"] for c in certs] == ["1", "2"]
    assert reader.stats["duplicates"] == 1
    assert reader.stats["parse_errors"] == 1
    assert json.loads(checkpoint.read_text()) == {"https://l/": 104}


def test_sqlite_stores_alerts_and_ignores_duplicates(tmp_path, detector):
    pipeline = CTPipelineManager(db_path=str(tmp_path / "t.db"), detector=detector)
    cert = {"issuer": "O=Rogue", "san": ["a.vinhcompany.com.vn"], "validity_days": 500, "serial": "ab"}

    first = pipeline.process_and_store(cert)
    second = pipeline.process_and_store(cert)

    assert isinstance(first["cert_id"], int)
    assert second["cert_id"] is None
    assert pipeline.conn.execute("SELECT COUNT(*) FROM cert_logs").fetchone()[0] == 1
    rows = pipeline.conn.execute("SELECT cert_id, rule FROM alerts ORDER BY rule").fetchall()
    assert rows == [(first["cert_id"], "EXCESSIVE_VALIDITY"), (first["cert_id"], "UNAPPROVED_ISSUER")]
    pipeline.close()


def test_baseline_keeps_documented_weaknesses(tmp_path):
    from ct_detector import CONFIG_PATH
    baseline = BaselineDetector(CONFIG_PATH)
    spoofed = {"issuer": "Not Let's Encrypt Fake CA", "san": ["a.vinhcompany.com.vn"], "validity_days": 90}
    assert baseline.analyze_certificate(spoofed)["alerts_count"] == 0
    combo = {"issuer": "O=Let's Encrypt", "san": ["vinhcompany-login.com"], "validity_days": 90}
    assert baseline.analyze_certificate(combo)["alerts_count"] == 0


def test_extra_baselines_cover_different_attacks():
    from ct_detector import CONFIG_PATH
    keyword, edit = KeywordBaseline(CONFIG_PATH), EditDistanceBaseline(CONFIG_PATH)

    def fired(detector, domain):
        cert = {"issuer": "O=Let's Encrypt", "san": [domain], "validity_days": 90}
        return detector.analyze_certificate(cert)["alerts_count"] > 0

    # Chính tên miền và subdomain hợp lệ không bị coi là nhái
    for detector in (keyword, edit):
        assert not fired(detector, "vinhcompany.com.vn")
        assert not fired(detector, "api.vinhcompany.com.vn")
    # B2 bắt ghép thương hiệu và giấu trong subdomain, bỏ lỡ lỗi gõ
    assert fired(keyword, "vinhcompany-login.com")
    assert fired(keyword, "vinhcompany.com.vn.evil.net")
    assert not fired(keyword, "vinhcompnay.com.vn")
    # B3 bắt lỗi gõ và đổi hậu tố, bỏ lỡ giấu trong subdomain
    assert fired(edit, "vinhcompnay.com.vn")
    assert fired(edit, "vinhcompany.net")
    assert not fired(edit, "vinhcompany.com.vn.evil.net")
