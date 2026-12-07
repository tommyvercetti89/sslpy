import argparse
import datetime
import io
import json
import socket
import ssl
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import sslpy  # noqa: E402
from sslpy import CheckStatus, SSLCertInspector, SSLPyCLI, create_client_socket, parse_target, resolve_host_addresses  # noqa: E402


# ---------------------------------------------------------------------------
# PKI / Cryptographic Fixture Helpers
# ---------------------------------------------------------------------------

def _make_ca_and_leaf(
    leaf_cn: str = "example.com",
    san_dns=None,
    san_ips=None,
    ocsp_urls=None,
    crl_urls=None,
    ca_issuers_urls=None,
    serial_number: int = 1001,
    crl_sign: bool = True,
):
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Let's Encrypt"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Test Intermediate CA"),
    ])
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(9001)
        .not_valid_before(now - datetime.timedelta(days=30))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(ca_ski, critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=crl_sign,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, leaf_cn),
    ])

    san_entries = []
    for d in (san_dns if san_dns is not None else [leaf_cn]):
        san_entries.append(x509.DNSName(d))
    for ip_val in (san_ips or []):
        import ipaddress
        san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_val)))

    builder = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(serial_number)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False)
    )
    if san_entries:
        builder = builder.add_extension(x509.SubjectAlternativeName(san_entries), critical=False)

    if crl_urls:
        dps = [
            x509.DistributionPoint(
                full_name=[x509.UniformResourceIdentifier(u)],
                relative_name=None,
                reasons=None,
                crl_issuer=None,
            )
            for u in crl_urls
        ]
        builder = builder.add_extension(x509.CRLDistributionPoints(dps), critical=False)

    aia_descs = []
    for u in (ocsp_urls or []):
        aia_descs.append(
            x509.AccessDescription(
                x509.AuthorityInformationAccessOID.OCSP,
                x509.UniformResourceIdentifier(u),
            )
        )
    for u in (ca_issuers_urls or []):
        aia_descs.append(
            x509.AccessDescription(
                x509.AuthorityInformationAccessOID.CA_ISSUERS,
                x509.UniformResourceIdentifier(u),
            )
        )
    if aia_descs:
        builder = builder.add_extension(x509.AuthorityInformationAccess(aia_descs), critical=False)

    leaf_cert = builder.sign(ca_key, hashes.SHA256())
    return ca_key, ca_cert, leaf_key, leaf_cert


def _build_crl_bytes(
    issuer_key,
    issuer_cert,
    last_update: datetime.datetime,
    next_update: datetime.datetime,
    revoked_serials=None,
    issuer_name_override=None,
    aki_override=None,
) -> bytes:
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer_name_override or issuer_cert.subject)
        .last_update(last_update)
        .next_update(next_update)
    )
    if aki_override is not None:
        builder = builder.add_extension(aki_override, critical=False)
    else:
        try:
            ski = issuer_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
            builder = builder.add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski),
                critical=False,
            )
        except Exception:
            pass

    for serial in (revoked_serials or []):
        rev = (
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(last_update)
            .build()
        )
        builder = builder.add_revoked_certificate(rev)

    crl = builder.sign(issuer_key, hashes.SHA256())
    return crl.public_bytes(serialization.Encoding.DER)


def _build_ocsp_response_bytes(
    leaf_cert,
    issuer_cert,
    signer_key,
    signer_cert,
    cert_status=ocsp.OCSPCertStatus.GOOD,
    this_update=None,
    next_update=None,
    embed_certs=None,
    encoding=ocsp.OCSPResponderEncoding.HASH,
) -> bytes:
    now = datetime.datetime.now(datetime.timezone.utc)
    t_upd = this_update if this_update is not None else (now - datetime.timedelta(minutes=5))
    n_upd = next_update
    rev_time = now - datetime.timedelta(hours=1) if cert_status == ocsp.OCSPCertStatus.REVOKED else None
    rev_reason = x509.ReasonFlags.key_compromise if cert_status == ocsp.OCSPCertStatus.REVOKED else None

    builder = ocsp.OCSPResponseBuilder().add_response(
        cert=leaf_cert,
        issuer=issuer_cert,
        algorithm=hashes.SHA1(),
        cert_status=cert_status,
        this_update=t_upd,
        next_update=n_upd,
        revocation_time=rev_time,
        revocation_reason=rev_reason,
    ).responder_id(encoding, signer_cert)

    if embed_certs:
        builder = builder.certificates(embed_certs)

    resp = builder.sign(signer_key, hashes.SHA256())
    return resp.public_bytes(serialization.Encoding.DER)


class _FakeHTTPResponse:
    def __init__(self, body: bytes):
        self._buf = io.BytesIO(body)

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def _make_base_cert_info(
    domain="example.com",
    starttls=None,
    sni=None,
    is_trusted=True,
    hsts_enabled=True,
    hsts_max_age=31536000,
    tls13=True,
    tls10=False,
    tls11=False,
    matrix_skipped=False,
    hsts_skipped=False,
    ocsp_status="GOOD",
    crl_status="NO_CRL_URL",
    caa_supported=True,
    caa_matched=True,
):
    if matrix_skipped:
        protocols = {"status": "SKIPPED", "check_status": CheckStatus.SKIPPED}
        legacy = {"status": "SKIPPED", "check_status": CheckStatus.SKIPPED}
    else:
        protocols = {
            "TLSv1.0": {"supported": tls10, "client_supported": True},
            "TLSv1.1": {"supported": tls11, "client_supported": True},
            "TLSv1.2": {"supported": True, "client_supported": True},
            "TLSv1.3": {"supported": tls13, "client_supported": True},
            "check_status": CheckStatus.FAIL if (tls10 or tls11) else CheckStatus.PASS,
        }
        legacy = {
            "static_rsa_accepted": False,
            "cbc_accepted": False,
            "check_status": CheckStatus.PASS,
        }

    if starttls:
        hsts = {"enabled": False, "check_status": CheckStatus.NOT_APPLICABLE, "status": "Uygulanamaz"}
        sec_headers = {"check_status": CheckStatus.NOT_APPLICABLE, "status": "Uygulanamaz"}
    elif hsts_skipped:
        hsts = {"enabled": False, "check_status": CheckStatus.SKIPPED, "status": "Atlandı"}
        sec_headers = {"check_status": CheckStatus.SKIPPED, "status": "Atlandı"}
    else:
        hsts = {
            "enabled": hsts_enabled,
            "max_age": hsts_max_age if hsts_enabled else None,
            "check_status": CheckStatus.PASS if hsts_enabled else CheckStatus.FAIL,
            "status": "Aktif" if hsts_enabled else "Eksik",
        }
        sec_headers = {
            "check_status": CheckStatus.PASS,
            "hsts": hsts,
            "csp": {"enabled": True, "check_status": CheckStatus.PASS},
            "x_frame_options": {"enabled": True, "check_status": CheckStatus.PASS},
            "x_content_type_options": {"enabled": True, "check_status": CheckStatus.PASS},
        }

    ocsp_cs = (
        CheckStatus.PASS if ocsp_status == "GOOD"
        else (CheckStatus.FAIL if ocsp_status == "REVOKED"
        else (CheckStatus.SKIPPED if ocsp_status == "SKIPPED"
        else (CheckStatus.NOT_APPLICABLE if ocsp_status == "NO_OCSP_RESPONDER" else CheckStatus.ERROR)))
    )
    crl_cs = (
        CheckStatus.PASS if crl_status == "GOOD"
        else (CheckStatus.FAIL if crl_status == "REVOKED"
        else (CheckStatus.SKIPPED if crl_status == "SKIPPED"
        else (CheckStatus.NOT_APPLICABLE if crl_status == "NO_CRL_URL" else CheckStatus.ERROR)))
    )

    return {
        "domain": domain,
        "port": 443,
        "sni": sni,
        "starttls": starttls,
        "ssl_version": "TLSv1.3",
        "days_remaining": 60,
        "is_expired": False,
        "is_expiring_soon": False,
        "public_key_type": "RSA",
        "public_key_size": 2048,
        "signature_algorithm": "sha256WithRSAEncryption",
        "subject": {"common_name": domain},
        "issuer": {"organization": "Let's Encrypt", "common_name": "R3"},
        "san": {"DNS": [domain], "IP": []},
        "trust": {
            "is_trusted": is_trusted,
            "check_status": CheckStatus.PASS if is_trusted is True else (CheckStatus.FAIL if is_trusted is False else CheckStatus.SKIPPED),
        },
        "cipher_details": {"name": "TLS_AES_256_GCM_SHA384", "has_pfs": True, "is_weak": False},
        "protocols": protocols,
        "legacy_ciphers": legacy,
        "hsts": hsts,
        "security_headers": sec_headers,
        "certificate_transparency": {"supported": True, "check_status": CheckStatus.PASS},
        "ocsp": {"status": ocsp_status, "check_status": ocsp_cs},
        "crl": {"status": crl_status, "check_status": crl_cs},
        "caa": {
            "supported": caa_supported,
            "matched": caa_matched,
            "check_status": CheckStatus.PASS if (caa_supported and caa_matched) else (CheckStatus.FAIL if caa_supported else CheckStatus.NOT_APPLICABLE),
            "records": [{"tag": "issue", "value": "letsencrypt.org"}] if caa_supported else [],
            "queried_domain": domain,
        },
    }


# ---------------------------------------------------------------------------
# 1. Python Compatibility Tests (3.8 - 3.13)
# ---------------------------------------------------------------------------

def test_python313_get_verified_and_unverified_chain():
    _, ca_cert, _, leaf_cert = _make_ca_and_leaf()
    leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)
    ca_der = ca_cert.public_bytes(serialization.Encoding.DER)

    class Py313VerifiedSock:
        def get_verified_chain(self):
            return [leaf_der, ca_der]

    class Py313UnverifiedSock:
        def get_unverified_chain(self):
            return [leaf_der, ca_der]

    inspector = SSLCertInspector()
    ders_v, src_v = inspector._get_peer_chain_ders(Py313VerifiedSock(), verified=True)
    ders_u, src_u = inspector._get_peer_chain_ders(Py313UnverifiedSock(), verified=False)
    assert src_v == "verified_chain"
    assert ders_v == [leaf_der, ca_der]
    assert src_u == "unverified_chain"
    assert ders_u == [leaf_der, ca_der]


def test_python38_to_312_peercert_fallback_local_store_and_aia():
    ca_url = "http://ca.example.com/issuer.cer"
    _, ca_cert, _, leaf_cert = _make_ca_and_leaf(ca_issuers_urls=[ca_url])
    leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)
    ca_der = ca_cert.public_bytes(serialization.Encoding.DER)

    class LegacyPythonSock:
        """Simulates Python 3.8-3.12 SSLSocket without get_verified_chain/get_unverified_chain."""
        def getpeercert(self, binary_form=False):
            return leaf_der if binary_form else {"subject": ((("commonName", "example.com"),),)}

    class FakeSSLContext:
        def get_ca_certs(self, binary_form=False):
            return [ca_der] if binary_form else []

    inspector = SSLCertInspector()

    # Case A: Reconstruct issuer from local SSLContext trust store
    ders, src = inspector._get_peer_chain_ders(LegacyPythonSock(), verified=True, ssl_ctx=FakeSSLContext())
    assert src == "peercert_fallback"
    assert ders == [leaf_der, ca_der]

    # Case B: Reconstruct issuer from AIA caIssuers URL when not in local trust store
    fake_opener = MagicMock()
    fake_opener.open.return_value = _FakeHTTPResponse(ca_der)
    with patch("urllib.request.build_opener", return_value=fake_opener):
        ders_aia, src_aia = inspector._get_peer_chain_ders(LegacyPythonSock(), verified=False, ssl_ctx=None)
    assert src_aia == "peercert_fallback"
    assert ders_aia == [leaf_der, ca_der]


def test_utc_datetime_helper_supports_cryptography_41_and_42_plus():
    naive_dt = datetime.datetime(2026, 6, 1, 12, 0, 0)
    aware_dt = datetime.datetime(2026, 6, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)

    class LegacyObj:
        not_valid_after = naive_dt

    class ModernObj:
        not_valid_after_utc = aware_dt

    res_legacy = sslpy._get_utc_datetime(LegacyObj(), "not_valid_after_utc", "not_valid_after")
    res_modern = sslpy._get_utc_datetime(ModernObj(), "not_valid_after_utc", "not_valid_after")
    assert res_legacy == aware_dt
    assert res_legacy.tzinfo == datetime.timezone.utc
    assert res_modern == aware_dt


# ---------------------------------------------------------------------------
# 2. CRL Validation Tests
# ---------------------------------------------------------------------------

def test_crl_valid_good_and_revoked():
    crl_url = "http://crl.example.com/ca.crl"
    ca_key, ca_cert, _, leaf_cert = _make_ca_and_leaf(crl_urls=[crl_url], serial_number=4242)
    now = datetime.datetime.now(datetime.timezone.utc)

    good_crl = _build_crl_bytes(ca_key, ca_cert, now - datetime.timedelta(hours=1), now + datetime.timedelta(days=7))
    revoked_crl = _build_crl_bytes(
        ca_key, ca_cert, now - datetime.timedelta(hours=1), now + datetime.timedelta(days=7), revoked_serials=[4242]
    )

    inspector = SSLCertInspector()
    with patch("urllib.request.build_opener", return_value=MagicMock(open=MagicMock(return_value=_FakeHTTPResponse(good_crl)))):
        res_good = inspector._check_crl(leaf_cert, issuer_cert=ca_cert, now=now)
    assert res_good["status"] == "GOOD"
    assert res_good["check_status"] == CheckStatus.PASS
    assert res_good["verified"] is True

    with patch("urllib.request.build_opener", return_value=MagicMock(open=MagicMock(return_value=_FakeHTTPResponse(revoked_crl)))):
        res_rev = inspector._check_crl(leaf_cert, issuer_cert=ca_cert, now=now)
    assert res_rev["status"] == "REVOKED"
    assert res_rev["check_status"] == CheckStatus.FAIL
    assert res_rev["verified"] is True


def test_crl_rejects_expired_not_yet_valid_invalid_sig_and_mismatched_issuer():
    crl_url = "http://crl.example.com/ca.crl"
    ca_key, ca_cert, _, leaf_cert = _make_ca_and_leaf(crl_urls=[crl_url])
    rogue_key, rogue_cert, _, _ = _make_ca_and_leaf(leaf_cn="rogue")
    now = datetime.datetime.now(datetime.timezone.utc)
    inspector = SSLCertInspector()

    # 1. Expired CRL
    expired_crl = _build_crl_bytes(ca_key, ca_cert, now - datetime.timedelta(days=10), now - datetime.timedelta(hours=1))
    with patch("urllib.request.build_opener", return_value=MagicMock(open=MagicMock(return_value=_FakeHTTPResponse(expired_crl)))):
        res = inspector._check_crl(leaf_cert, issuer_cert=ca_cert, now=now)
    assert res["status"] == "ERROR"
    assert res["check_status"] == CheckStatus.ERROR
    assert res["verified"] is False

    # 2. Not-yet-valid CRL
    future_crl = _build_crl_bytes(ca_key, ca_cert, now + datetime.timedelta(hours=2), now + datetime.timedelta(days=7))
    with patch("urllib.request.build_opener", return_value=MagicMock(open=MagicMock(return_value=_FakeHTTPResponse(future_crl)))):
        res = inspector._check_crl(leaf_cert, issuer_cert=ca_cert, now=now)
    assert res["status"] == "ERROR"
    assert res["verified"] is False

    # 3. Invalid signature (signed with rogue key, claiming CA subject)
    bad_sig_crl = _build_crl_bytes(
        rogue_key, ca_cert, now - datetime.timedelta(hours=1), now + datetime.timedelta(days=7), issuer_name_override=ca_cert.subject
    )
    with patch("urllib.request.build_opener", return_value=MagicMock(open=MagicMock(return_value=_FakeHTTPResponse(bad_sig_crl)))):
        res = inspector._check_crl(leaf_cert, issuer_cert=ca_cert, now=now)
    assert res["status"] == "ERROR"
    assert res["verified"] is False

    # 4. Mismatched issuer
    rogue_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Rogue CA")])
    mismatch_crl = _build_crl_bytes(
        rogue_key, rogue_cert, now - datetime.timedelta(hours=1), now + datetime.timedelta(days=7), issuer_name_override=rogue_name
    )
    with patch("urllib.request.build_opener", return_value=MagicMock(open=MagicMock(return_value=_FakeHTTPResponse(mismatch_crl)))):
        res = inspector._check_crl(leaf_cert, issuer_cert=ca_cert, now=now)
    assert res["status"] == "ERROR"
    assert res["verified"] is False

    # 5. Missing issuer cert -> never GOOD
    res_no_issuer = inspector._check_crl(leaf_cert, issuer_cert=None, now=now)
    assert res_no_issuer["status"] == "ERROR"
    assert res_no_issuer["verified"] is False


def test_crl_alternative_url_failover():
    url1 = "http://crl1.example.com/ca.crl"
    url2 = "http://crl2.example.com/ca.crl"
    ca_key, ca_cert, _, leaf_cert = _make_ca_and_leaf(crl_urls=[url1, url2])
    now = datetime.datetime.now(datetime.timezone.utc)
    expired_crl = _build_crl_bytes(ca_key, ca_cert, now - datetime.timedelta(days=5), now - datetime.timedelta(hours=1))
    valid_crl = _build_crl_bytes(ca_key, ca_cert, now - datetime.timedelta(hours=1), now + datetime.timedelta(days=5))

    def _open_side_effect(req, timeout=5):
        if req.full_url == url1:
            return _FakeHTTPResponse(expired_crl)
        return _FakeHTTPResponse(valid_crl)

    inspector = SSLCertInspector()
    with patch("urllib.request.build_opener", return_value=MagicMock(open=MagicMock(side_effect=_open_side_effect))):
        res = inspector._check_crl(leaf_cert, issuer_cert=ca_cert, now=now)
    assert res["status"] == "GOOD"
    assert res["url"] == url2
    assert len(res["errors"]) == 1


# ---------------------------------------------------------------------------
# 3. OCSP Validation Tests
# ---------------------------------------------------------------------------

def test_ocsp_valid_direct_ca_and_authorized_delegated_responder():
    ocsp_url = "http://ocsp.example.com"
    ca_key, ca_cert, _, leaf_cert = _make_ca_and_leaf(ocsp_urls=[ocsp_url], serial_number=777)
    now = datetime.datetime.now(datetime.timezone.utc)

    # Direct CA-signed GOOD response
    good_bytes = _build_ocsp_response_bytes(
        leaf_cert, ca_cert, ca_key, ca_cert,
        cert_status=ocsp.OCSPCertStatus.GOOD,
        this_update=now - datetime.timedelta(minutes=5),
        next_update=now + datetime.timedelta(hours=12),
    )
    inspector = SSLCertInspector()
    with patch("urllib.request.build_opener", return_value=MagicMock(open=MagicMock(return_value=_FakeHTTPResponse(good_bytes)))):
        res_good = inspector._check_ocsp(leaf_cert, ca_cert, now=now)
    assert res_good["status"] == "GOOD"
    assert res_good["check_status"] == CheckStatus.PASS
    assert res_good["verified"] is True

    # Delegated OCSP responder with OCSPSigning EKU issued by CA -> REVOKED
    resp_key = ec.generate_private_key(ec.SECP256R1())
    resp_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Delegated OCSP Responder")])
    resp_cert = (
        x509.CertificateBuilder()
        .subject_name(resp_name)
        .issuer_name(ca_cert.subject)
        .public_key(resp_key.public_key())
        .serial_number(8888)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    rev_bytes = _build_ocsp_response_bytes(
        leaf_cert, ca_cert, resp_key, resp_cert,
        cert_status=ocsp.OCSPCertStatus.REVOKED,
        this_update=now - datetime.timedelta(minutes=5),
        next_update=now + datetime.timedelta(hours=12),
        embed_certs=[resp_cert],
    )
    with patch("urllib.request.build_opener", return_value=MagicMock(open=MagicMock(return_value=_FakeHTTPResponse(rev_bytes)))):
        res_rev = inspector._check_ocsp(leaf_cert, ca_cert, now=now)
    assert res_rev["status"] == "REVOKED"
    assert res_rev["check_status"] == CheckStatus.FAIL
    assert res_rev["verified"] is True


def test_ocsp_rejects_expired_invalid_sig_unauthorized_and_mismatched_certid():
    ocsp_url = "http://ocsp.example.com"
    ca_key, ca_cert, _, leaf_cert = _make_ca_and_leaf(ocsp_urls=[ocsp_url], serial_number=111)
    _, _, _, other_leaf = _make_ca_and_leaf(ocsp_urls=[ocsp_url], serial_number=222)
    now = datetime.datetime.now(datetime.timezone.utc)
    inspector = SSLCertInspector()

    # 1. Expired OCSP response
    expired_bytes = _build_ocsp_response_bytes(
        leaf_cert, ca_cert, ca_key, ca_cert,
        this_update=now - datetime.timedelta(days=2),
        next_update=now - datetime.timedelta(minutes=10),
    )
    with patch("urllib.request.build_opener", return_value=MagicMock(open=MagicMock(return_value=_FakeHTTPResponse(expired_bytes)))):
        res_exp = inspector._check_ocsp(leaf_cert, ca_cert, now=now)
    assert res_exp["status"] == "ERROR"
    assert res_exp["verified"] is False

    # 2. Invalid signature (tampered bytes)
    valid_bytes = _build_ocsp_response_bytes(
        leaf_cert, ca_cert, ca_key, ca_cert,
        this_update=now - datetime.timedelta(minutes=5),
        next_update=now + datetime.timedelta(hours=6),
    )
    tampered_bytes = valid_bytes[:-1] + bytes([valid_bytes[-1] ^ 0xFF])
    with patch("urllib.request.build_opener", return_value=MagicMock(open=MagicMock(return_value=_FakeHTTPResponse(tampered_bytes)))):
        res_tamper = inspector._check_ocsp(leaf_cert, ca_cert, now=now)
    assert res_tamper["status"] == "ERROR"
    assert res_tamper["verified"] is False

    # 3. Mismatched CertID (signed for other_leaf serial 222, checked against leaf_cert serial 111)
    mismatch_bytes = _build_ocsp_response_bytes(
        other_leaf, ca_cert, ca_key, ca_cert,
        this_update=now - datetime.timedelta(minutes=5),
        next_update=now + datetime.timedelta(hours=6),
    )
    with patch("urllib.request.build_opener", return_value=MagicMock(open=MagicMock(return_value=_FakeHTTPResponse(mismatch_bytes)))):
        res_mismatch = inspector._check_ocsp(leaf_cert, ca_cert, now=now)
    assert res_mismatch["status"] == "ERROR"
    assert res_mismatch["verified"] is False

    # 4. Unauthorized responder (cert issued by CA WITHOUT OCSPSigning EKU)
    unauth_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    unauth_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "No EKU Responder")]))
        .issuer_name(ca_cert.subject)
        .public_key(unauth_key.public_key())
        .serial_number(9999)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(ca_key, hashes.SHA256())
    )
    unauth_bytes = _build_ocsp_response_bytes(
        leaf_cert, ca_cert, unauth_key, unauth_cert,
        this_update=now - datetime.timedelta(minutes=5),
        next_update=now + datetime.timedelta(hours=6),
        embed_certs=[unauth_cert],
    )
    with patch("urllib.request.build_opener", return_value=MagicMock(open=MagicMock(return_value=_FakeHTTPResponse(unauth_bytes)))):
        res_unauth = inspector._check_ocsp(leaf_cert, ca_cert, now=now)
    assert res_unauth["status"] == "ERROR"
    assert res_unauth["verified"] is False

    # 5. Missing issuer -> UNKNOWN
    res_no_issuer = inspector._check_ocsp(leaf_cert, None, now=now)
    assert res_no_issuer["status"] == "UNKNOWN"
    assert res_no_issuer["check_status"] == CheckStatus.ERROR
    assert res_no_issuer["verified"] is False


# ---------------------------------------------------------------------------
# 4. HSTS Validation & Scoring Tests
# ---------------------------------------------------------------------------

def test_hsts_max_age_zero_valid_and_malformed():
    inspector = SSLCertInspector()

    valid_long = inspector._parse_hsts_header("max-age=31536000; includeSubDomains; preload")
    assert valid_long["enabled"] is True
    assert valid_long["max_age"] == 31536000
    assert valid_long["include_subdomains"] is True
    assert valid_long["preload"] is True
    assert valid_long["check_status"] == CheckStatus.PASS

    disabled = inspector._parse_hsts_header("max-age=0; includeSubDomains")
    assert disabled["enabled"] is False
    assert disabled["disabled_by_zero"] is True
    assert disabled["max_age"] == 0
    assert disabled["check_status"] == CheckStatus.FAIL

    for bad_hdr in ["max-age=abc", "max-age=-10", "includeSubDomains", "max-age=100; max-age=200", ""]:
        malformed = inspector._parse_hsts_header(bad_hdr)
        assert malformed["enabled"] is False
        assert malformed["malformed"] is True
        assert malformed["check_status"] == CheckStatus.FAIL

    # Verify scoring penalizes max-age=0 and does not award A+
    info_zero = _make_base_cert_info(hsts_enabled=False)
    info_zero["hsts"] = disabled
    ev_zero = inspector._evaluate_security_detailed(info_zero)
    assert ev_zero["score"] == 90
    assert ev_zero["grade"] == "A"


# ---------------------------------------------------------------------------
# 5 & 6. Skipped, NOT_APPLICABLE & A+ Grading Tests
# ---------------------------------------------------------------------------

def test_skipped_and_not_applicable_scoring():
    inspector = SSLCertInspector()

    # STARTTLS service: HTTP headers and HSTS are NOT_APPLICABLE -> zero penalty, can reach A+
    smtp_info = _make_base_cert_info(domain="mail.example.com", starttls="smtp")
    ev_smtp = inspector._evaluate_security_detailed(smtp_info)
    assert ev_smtp["score"] == 100
    assert ev_smtp["grade"] == "A+"
    assert ev_smtp["check_statuses"]["hsts"] == CheckStatus.NOT_APPLICABLE
    assert ev_smtp["check_statuses"]["security_headers"] == CheckStatus.NOT_APPLICABLE

    # Explicitly skipped HSTS (--no-hsts): 0 score penalty, but grade capped at A (no A+)
    no_hsts_info = _make_base_cert_info(hsts_skipped=True)
    ev_no_hsts = inspector._evaluate_security_detailed(no_hsts_info)
    assert ev_no_hsts["score"] == 100
    assert ev_no_hsts["grade"] == "A"
    assert ev_no_hsts["check_statuses"]["hsts"] == CheckStatus.SKIPPED


def test_aplus_denied_when_protocol_checks_skipped():
    inspector = SSLCertInspector()

    # Full scan -> A+
    full_info = _make_base_cert_info(matrix_skipped=False)
    ev_full = inspector._evaluate_security_detailed(full_info)
    assert ev_full["score"] == 100
    assert ev_full["grade"] == "A+"
    assert ev_full["coverage"]["complete"] is True

    # Protocol & cipher matrix skipped (--no-matrix) -> score still 100, grade MUST NOT be A+
    skipped_matrix = _make_base_cert_info(matrix_skipped=True)
    ev_skip = inspector._evaluate_security_detailed(skipped_matrix)
    assert ev_skip["score"] == 100
    assert ev_skip["grade"] == "A"
    assert ev_skip["coverage"]["complete"] is False
    assert "protocols" in ev_skip["coverage"]["skipped_checks"]
    assert ev_skip["coverage"]["grade_cap"] == "A"

    # Verification skipped (--no-verify) -> capped at B
    no_verify = _make_base_cert_info(is_trusted=None)
    ev_nv = inspector._evaluate_security_detailed(no_verify)
    assert ev_nv["grade"] == "B"


# ---------------------------------------------------------------------------
# 7. IPv4 and IPv6 Resolution & Connectivity Tests
# ---------------------------------------------------------------------------

def test_ipv4_and_ipv6_resolution_and_proxy_formatting():
    # Ensure socket.gethostbyname is completely absent from sslpy.py
    src_text = (ROOT_DIR / "sslpy.py").read_text(encoding="utf-8")
    assert "gethostbyname" not in src_text

    # IPv4 and IPv6 literal resolution
    assert resolve_host_addresses("192.0.2.10", 443) == ["192.0.2.10"]
    assert resolve_host_addresses("2001:db8::1", 443) == ["2001:db8::1"]
    assert resolve_host_addresses("[2001:db8::1]", 443) == ["2001:db8::1"]

    # IPv6-only hostname via socket.getaddrinfo
    fake_addrinfo = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::99", 443, 0, 0)),
    ]
    with patch("socket.getaddrinfo", return_value=fake_addrinfo):
        assert resolve_host_addresses("ipv6only.example.com", 443) == ["2001:db8::99"]

    # parse_target handles IPv6 forms
    assert parse_target("[2001:db8::1]:8443") == ("2001:db8::1", 8443)
    assert parse_target("2001:db8::1") == ("2001:db8::1", 443)

    # Proxy CONNECT brackets IPv6 literals
    fake_sock = MagicMock()
    fake_sock.recv.return_value = b"HTTP/1.1 200 Connection Established\r\n\r\n"
    with patch("socket.create_connection", return_value=fake_sock):
        create_client_socket("2001:db8::1", 443, timeout=5, proxy_url="http://127.0.0.1:8080")
    sent_payload = fake_sock.sendall.call_args[0][0].decode("latin1")
    assert "CONNECT [2001:db8::1]:443 HTTP/1.1" in sent_payload
    assert "Host: [2001:db8::1]:443" in sent_payload


# ---------------------------------------------------------------------------
# 8. Custom CA Bundle Failure Tests
# ---------------------------------------------------------------------------

def test_custom_ca_bundle_failures_do_not_fallback(tmp_path):
    # 1. Non-existent path
    missing_path = str(tmp_path / "does_not_exist.pem")
    inspector_missing = SSLCertInspector(ca_bundle=missing_path)
    res, err = inspector_missing.inspect("example.com")
    assert res == {}
    assert err is not None and "bulunamadı" in err

    # 2. Empty file
    empty_file = tmp_path / "empty.pem"
    empty_file.write_text("", encoding="utf-8")
    inspector_empty = SSLCertInspector(ca_bundle=str(empty_file))
    res_e, err_e = inspector_empty.inspect("example.com")
    assert res_e == {}
    assert err_e is not None

    # 3. Corrupt PEM file
    corrupt_file = tmp_path / "corrupt.pem"
    corrupt_file.write_text("NOT A VALID PEM CERTIFICATE", encoding="utf-8")
    inspector_corrupt = SSLCertInspector(ca_bundle=str(corrupt_file))
    res_c, err_c = inspector_corrupt.inspect("example.com")
    assert res_c == {}
    assert err_c is not None

    # 4. Valid PEM bundle loads without fallback to system store
    _, ca_cert, _, _ = _make_ca_and_leaf()
    valid_bundle = tmp_path / "valid_ca.pem"
    valid_bundle.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    inspector_valid = SSLCertInspector(ca_bundle=str(valid_bundle))
    ctx = inspector_valid._build_verified_ssl_context()
    assert len(ctx.get_ca_certs(binary_form=True)) == 1


# ---------------------------------------------------------------------------
# 9. JSON / HTML Output Combination Tests
# ---------------------------------------------------------------------------

def test_output_format_combinations_and_conflicts(tmp_path, capsys):
    def _ns(**kwargs):
        defaults = dict(json=False, html=False, csv=False, markdown=False, output=None)
        defaults.update(kwargs)
        return argparse.Namespace(**defaults)

    # -j --html -> JSON on stdout + HTML to default file
    stdout_j, exports = sslpy.resolve_output_plan(_ns(json=True, html=True))
    assert stdout_j is True
    assert exports == [("html", "sslpy_report.html")]

    # -j -o report.html -> JSON on stdout + HTML to report.html
    stdout_j, exports = sslpy.resolve_output_plan(_ns(json=True, output="report.html"))
    assert stdout_j is True
    assert exports == [("html", "report.html")]

    # -j --html -o out.json -> JSON on stdout + JSON to out.json + HTML to out.html
    stdout_j, exports = sslpy.resolve_output_plan(_ns(json=True, html=True, output="out.json"))
    assert stdout_j is True
    assert ("json", "out.json") in exports
    assert ("html", "out.html") in exports

    # --html --csv -> both exported
    stdout_j, exports = sslpy.resolve_output_plan(_ns(html=True, csv=True))
    assert stdout_j is False
    assert exports == [("html", "sslpy_report.html"), ("csv", "sslpy_report.csv")]

    # Conflicting flag and extension -> ValueError
    with pytest.raises(ValueError):
        sslpy.resolve_output_plan(_ns(html=True, output="conflict.csv"))

    # End-to-end main() with -j and -o report.html ensures HTML file contains HTML (never JSON!)
    html_out = tmp_path / "audit.html"
    sample_res = _make_base_cert_info()
    sample_res["security_evaluation"] = SSLCertInspector()._evaluate_security_detailed(sample_res)
    sample_res["scan_time"] = 0.1
    sample_res["ip_address"] = "192.0.2.1"
    sample_res["chain"] = []
    sample_res["alpn"] = {"supported": True, "selected": "h2", "status": "HTTP/2 (h2) Aktif"}

    with patch.object(SSLPyCLI, "inspect_target", return_value=sample_res):
        with patch.object(sys, "argv", ["sslpy.py", "example.com", "-j", "-o", str(html_out)]):
            sslpy.main()

    captured = capsys.readouterr()
    parsed_stdout = json.loads(captured.out)
    assert parsed_stdout["domain"] == "example.com"
    html_text = html_out.read_text(encoding="utf-8")
    assert html_text.lstrip().startswith("<!DOCTYPE html>")


# ---------------------------------------------------------------------------
# 10. CAA issue / issuewild & Safe CA Matching Tests
# ---------------------------------------------------------------------------

def _fake_caa_answers(records):
    class _RData:
        def __init__(self, flags, tag, value):
            self.flags = flags
            self.tag = tag.encode("ascii")
            self.value = value.encode("utf-8")

    return [_RData(0, tag, val) for tag, val in records]


def test_caa_issue_issuewild_and_unknown_ca_handling():
    inspector = SSLCertInspector()

    # 1. Non-wildcard ignores issuewild and uses issue
    with patch("dns.resolver.Resolver") as mock_resolver_cls:
        mock_resolver_cls.return_value.resolve.return_value = _fake_caa_answers([
            ("issue", "letsencrypt.org"),
            ("issuewild", "digicert.com"),
        ])
        res = inspector._check_caa_records("example.com", "Let's Encrypt", is_wildcard=False)
    assert res["matched"] is True
    assert res["check_status"] == CheckStatus.PASS
    assert res["applicable_tag"] == "issue"

    # 2. Wildcard uses issuewild over issue (RFC 8659)
    with patch("dns.resolver.Resolver") as mock_resolver_cls:
        mock_resolver_cls.return_value.resolve.return_value = _fake_caa_answers([
            ("issue", "letsencrypt.org"),
            ("issuewild", "digicert.com"),
        ])
        res_wild_le = inspector._check_caa_records("sub.example.com", "Let's Encrypt", is_wildcard=True)
        res_wild_dc = inspector._check_caa_records("sub.example.com", "DigiCert Inc", is_wildcard=True)
    assert res_wild_le["matched"] is False
    assert res_wild_le["check_status"] == CheckStatus.FAIL
    assert res_wild_le["applicable_tag"] == "issuewild"
    assert res_wild_dc["matched"] is True
    assert res_wild_dc["check_status"] == CheckStatus.PASS

    # 3. Substring trap: pki.example.com must NOT match unrelated CAs
    with patch("dns.resolver.Resolver") as mock_resolver_cls:
        mock_resolver_cls.return_value.resolve.return_value = _fake_caa_answers([
            ("issue", "pki.example.com"),
        ])
        res_trap = inspector._check_caa_records("example.com", "Example Trust Authority", is_wildcard=False)
    assert res_trap["matched"] is None
    assert res_trap["unknown_ca"] is True
    assert res_trap["check_status"] == CheckStatus.ERROR

    # 4. Deny-all ';' blocks issuance
    with patch("dns.resolver.Resolver") as mock_resolver_cls:
        mock_resolver_cls.return_value.resolve.return_value = _fake_caa_answers([
            ("issue", ";"),
        ])
        res_deny = inspector._check_caa_records("example.com", "Let's Encrypt", is_wildcard=False)
    assert res_deny["matched"] is False
    assert res_deny["check_status"] == CheckStatus.FAIL


# ---------------------------------------------------------------------------
# 11. Custom SNI with IP-Based Targets Tests
# ---------------------------------------------------------------------------

def test_custom_sni_with_ip_target_connects_to_ip_not_sni():
    inspector = SSLCertInspector()
    raw_http_response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
        b"X-Frame-Options: DENY\r\n"
        b"\r\n"
    )

    class FakeSSLSocket:
        def __init__(self):
            self.sent = b""
            self._stream = io.BytesIO(raw_http_response)

        def sendall(self, data):
            self.sent += data

        def makefile(self, mode="r", buffering=-1):
            return io.BytesIO(raw_http_response)

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    fake_ssl_sock = FakeSSLSocket()
    fake_raw_sock = MagicMock()
    fake_raw_sock.__enter__ = MagicMock(return_value=fake_raw_sock)
    fake_raw_sock.__exit__ = MagicMock(return_value=False)

    fake_ctx = MagicMock()
    fake_ctx.wrap_socket.return_value = fake_ssl_sock

    with patch.object(inspector, "_create_connected_socket", return_value=fake_raw_sock) as mock_conn:
        with patch.object(inspector, "_build_verified_ssl_context", return_value=fake_ctx):
            res = inspector._check_security_headers(
                "2001:db8::10",
                port=8443,
                verify=True,
                sni="cdn.example.com",
                check_hsts=True,
            )

    # TCP connection went to the IP target, NOT to sni
    mock_conn.assert_called_once_with("2001:db8::10", 8443, timeout=inspector.timeout)
    # TLS SNI & HTTP Host header used the custom SNI
    fake_ctx.wrap_socket.assert_called_once_with(fake_raw_sock, server_hostname="cdn.example.com")
    sent_str = fake_ssl_sock.sent.decode("latin1")
    assert "Host: cdn.example.com:8443\r\n" in sent_str
    assert res["hsts"]["enabled"] is True
    assert res["hsts"]["max_age"] == 31536000
    assert res["target_host"] == "2001:db8::10"
    assert res["sni"] == "cdn.example.com"


def test_ocsp_not_yet_valid_and_alternative_url_failover():
    url1 = "http://ocsp1.example.com"
    url2 = "http://ocsp2.example.com"
    ca_key, ca_cert, _, leaf_cert = _make_ca_and_leaf(ocsp_urls=[url1, url2], serial_number=555)
    now = datetime.datetime.now(datetime.timezone.utc)

    future_bytes = _build_ocsp_response_bytes(
        leaf_cert, ca_cert, ca_key, ca_cert,
        this_update=now + datetime.timedelta(hours=2),
        next_update=now + datetime.timedelta(hours=6),
    )
    good_bytes = _build_ocsp_response_bytes(
        leaf_cert, ca_cert, ca_key, ca_cert,
        this_update=now - datetime.timedelta(minutes=5),
        next_update=now + datetime.timedelta(hours=6),
    )

    inspector = SSLCertInspector()
    with patch("urllib.request.build_opener", return_value=MagicMock(open=MagicMock(return_value=_FakeHTTPResponse(future_bytes)))):
        res_future = inspector._check_ocsp(leaf_cert, ca_cert, now=now)
    assert res_future["status"] == "ERROR"
    assert res_future["verified"] is False

    def _open_side_effect(req, timeout=5):
        if req.full_url == url1:
            return _FakeHTTPResponse(future_bytes)
        return _FakeHTTPResponse(good_bytes)

    with patch("urllib.request.build_opener", return_value=MagicMock(open=MagicMock(side_effect=_open_side_effect))):
        res_failover = inspector._check_ocsp(leaf_cert, ca_cert, now=now)
    assert res_failover["status"] == "GOOD"
    assert res_failover["responder_url"] == url2
    assert len(res_failover["errors"]) == 1


def test_inspect_end_to_end_legacy_socket_ip_with_custom_sni(tmp_path):
    _, ca_cert, _, leaf_cert = _make_ca_and_leaf(leaf_cn="cdn.example.com", san_dns=["cdn.example.com"])
    leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)
    ca_der = ca_cert.public_bytes(serialization.Encoding.DER)

    class LegacySSLSock:
        def getpeercert(self, binary_form=False):
            return leaf_der if binary_form else {}

        def cipher(self):
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

        def version(self):
            return "TLSv1.3"

        def selected_alpn_protocol(self):
            return "h2"

        def getpeername(self):
            return ("192.0.2.50", 443)

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    fake_raw_sock = MagicMock()
    fake_raw_sock.__enter__ = MagicMock(return_value=fake_raw_sock)
    fake_raw_sock.__exit__ = MagicMock(return_value=False)

    fake_ctx = MagicMock()
    fake_ctx.get_ca_certs.return_value = [ca_der]
    fake_ctx.wrap_socket.return_value = LegacySSLSock()

    inspector = SSLCertInspector()
    with patch.object(inspector, "_build_verified_ssl_context", return_value=fake_ctx):
        with patch.object(inspector, "_create_connected_socket", return_value=fake_raw_sock):
            res, err = inspector.inspect(
                "192.0.2.50",
                port=443,
                sni="cdn.example.com",
                check_ocsp=False,
                check_crl=False,
                check_caa=False,
                check_hsts=False,
                check_matrix=False,
            )

    assert err is None
    assert res["chain_source"] == "peercert_fallback"
    assert len(res["chain"]) == 2
    assert res["ip_address"] == "192.0.2.50"
    assert res["sni"] == "cdn.example.com"
    assert res["security_evaluation"]["grade"] == "A"
    assert not any("SAN" in f["message"] for f in res["security_evaluation"]["findings"])

    # Verify CSV and Markdown exporters treat SKIPPED protocols accurately as 'Atlandı'
    res["scan_time"] = 0.05
    csv_path = tmp_path / "out.csv"
    md_path = tmp_path / "out.md"
    sslpy.CSVExporter.export([res], str(csv_path))
    sslpy.MarkdownExporter.export([res], str(md_path))
    assert "Atlandı" in csv_path.read_text(encoding="utf-8-sig")
    assert "--no-matrix" in md_path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 12. Bug-Scan Regression Tests
# ---------------------------------------------------------------------------

def test_find_verified_issuer_handles_unordered_chain_and_rejects_spoof():
    ca_key, ca_cert, _, leaf_cert = _make_ca_and_leaf()
    spoof_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    # Spoof cert has identical subject DN to ca_cert, but different key
    spoof_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_cert.subject)
        .issuer_name(ca_cert.subject)
        .public_key(spoof_key.public_key())
        .serial_number(99999)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(spoof_key, hashes.SHA256())
    )
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Root CA")])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(root_key, hashes.SHA256())
    )

    # Unordered chain [leaf, root, spoof, real_ca] must pick real_ca
    found = SSLCertInspector._find_verified_issuer(leaf_cert, [leaf_cert, root_cert, spoof_cert, ca_cert])
    assert found is not None
    assert found.serial_number == ca_cert.serial_number

    # Spoof-only chain must return None rather than accepting spoof_cert
    assert SSLCertInspector._find_verified_issuer(leaf_cert, [leaf_cert, spoof_cert]) is None

    # CRL check with spoof-only chain_certs must fail with ERROR, never use spoof key
    crl_url = "http://crl.example.com/ca.crl"
    _, _, _, crl_leaf = _make_ca_and_leaf(crl_urls=[crl_url])
    res_crl = SSLCertInspector()._check_crl(crl_leaf, issuer_cert=None, chain_certs=[crl_leaf, spoof_cert], now=now)
    assert res_crl["status"] == "ERROR"
    assert res_crl["verified"] is False


def test_ocsp_key_rollover_selects_matching_authorized_signer():
    ocsp_url = "http://ocsp.example.com"
    ca_key, ca_cert, _, leaf_cert = _make_ca_and_leaf(ocsp_urls=[ocsp_url], serial_number=313)
    now = datetime.datetime.now(datetime.timezone.utc)
    shared_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Shared OCSP Responder")])

    old_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    old_cert = (
        x509.CertificateBuilder()
        .subject_name(shared_subject)
        .issuer_name(ca_cert.subject)
        .public_key(old_key.public_key())
        .serial_number(5001)
        .not_valid_before(now - datetime.timedelta(days=10))
        .not_valid_after(now + datetime.timedelta(days=10))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    new_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    new_cert = (
        x509.CertificateBuilder()
        .subject_name(shared_subject)
        .issuer_name(ca_cert.subject)
        .public_key(new_key.public_key())
        .serial_number(5002)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    # Signed by new_cert, encoded by NAME (matching both old_cert and new_cert), old_cert listed first
    resp_bytes = _build_ocsp_response_bytes(
        leaf_cert, ca_cert, new_key, new_cert,
        this_update=now - datetime.timedelta(minutes=5),
        next_update=now + datetime.timedelta(hours=12),
        embed_certs=[old_cert, new_cert],
        encoding=ocsp.OCSPResponderEncoding.NAME,
    )
    inspector = SSLCertInspector()
    with patch("urllib.request.build_opener", return_value=MagicMock(open=MagicMock(return_value=_FakeHTTPResponse(resp_bytes)))):
        res = inspector._check_ocsp(leaf_cert, ca_cert, now=now)
    assert res["status"] == "GOOD"
    assert res["verified"] is True


def test_not_yet_valid_and_missing_san_mismatch_penalized_and_graded_f():
    inspector = SSLCertInspector()

    # 1. Not-yet-valid leaf cert
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key, ca_cert, _, _ = _make_ca_and_leaf()
    future_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    future_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")]))
        .issuer_name(ca_cert.subject)
        .public_key(future_key.public_key())
        .serial_number(7001)
        .not_valid_before(now + datetime.timedelta(days=5))
        .not_valid_after(now + datetime.timedelta(days=60))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com")]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_info = inspector._extract_leaf_info(future_cert, future_cert.public_bytes(serialization.Encoding.DER))
    assert leaf_info["is_not_yet_valid"] is True

    nyv_info = _make_base_cert_info()
    nyv_info["is_not_yet_valid"] = True
    nyv_info["not_before"] = leaf_info["not_before"]
    ev_nyv = inspector._evaluate_security_detailed(nyv_info)
    assert ev_nyv["score"] <= 50
    assert ev_nyv["grade"] == "F"

    # 2. Missing SAN + mismatched CN must penalize -40 and grade F
    no_san_info = _make_base_cert_info(domain="victim.example.com")
    no_san_info["san"] = {"DNS": [], "IP": []}
    no_san_info["subject"] = {"common_name": "attacker.example.org"}
    ev_nosan = inspector._evaluate_security_detailed(no_san_info)
    assert ev_nosan["score"] == 60
    assert ev_nosan["grade"] == "F"

    # 3. Wildcard matching must reject IP literals and bare suffix '.example.com'
    assert SSLCertInspector._hostname_matches_pattern("api.example.com", "*.example.com") is True
    assert SSLCertInspector._hostname_matches_pattern("a.b.example.com", "*.example.com") is False
    assert SSLCertInspector._hostname_matches_pattern(".example.com", "*.example.com") is False
    assert SSLCertInspector._hostname_matches_pattern("192.0.2.1", "*.0.2.1") is False


def test_hsts_duplicate_directives_and_invalid_tokens():
    inspector = SSLCertInspector()
    for bad in [
        "max-age=31536000; includeSubDomains; includeSubDomains",
        "max-age=31536000; preload; preload",
        "max-age=31536000; bad token!",
    ]:
        parsed = inspector._parse_hsts_header(bad)
        assert parsed["malformed"] is True
        assert parsed["enabled"] is False
        assert parsed["check_status"] == CheckStatus.FAIL


def test_caa_dns_failure_returns_error_not_not_applicable():
    import dns.exception
    inspector = SSLCertInspector()
    with patch("dns.resolver.Resolver") as mock_resolver_cls:
        mock_resolver_cls.return_value.resolve.side_effect = dns.exception.Timeout()
        res = inspector._check_caa_records("example.com", "Let's Encrypt")
    assert res["supported"] is False
    assert res["check_status"] == CheckStatus.ERROR


def test_protocol_and_legacy_probe_failures_prevent_aplus():
    inspector = SSLCertInspector()
    _, ca_cert, _, leaf_cert = _make_ca_and_leaf(leaf_cn="example.com", san_dns=["example.com"])
    leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)
    ca_der = ca_cert.public_bytes(serialization.Encoding.DER)

    class MockVerifiedSock:
        def get_verified_chain(self):
            return [leaf_der, ca_der]

        def cipher(self):
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

        def version(self):
            return "TLSv1.3"

        def selected_alpn_protocol(self):
            return "h2"

        def getpeername(self):
            return ("192.0.2.1", 443)

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    fake_raw_sock = MagicMock()
    fake_raw_sock.__enter__ = MagicMock(return_value=fake_raw_sock)
    fake_raw_sock.__exit__ = MagicMock(return_value=False)

    fake_ctx = MagicMock()
    fake_ctx.wrap_socket.return_value = MockVerifiedSock()

    failed_matrix = {
        "TLSv1.0": {"supported": False, "client_supported": True, "network_error": True},
        "TLSv1.1": {"supported": False, "client_supported": True, "network_error": True},
        "TLSv1.2": {"supported": False, "client_supported": True, "network_error": True},
        "TLSv1.3": {"supported": False, "client_supported": True, "network_error": True},
    }
    failed_legacy = {
        "static_rsa_accepted": False,
        "static_rsa_cipher": None,
        "cbc_accepted": False,
        "cbc_cipher": None,
        "details": [],
        "errors": ["timed out"],
    }
    good_headers = {
        "check_status": CheckStatus.PASS,
        "hsts": {"enabled": True, "max_age": 31536000, "check_status": CheckStatus.PASS},
        "csp": {"enabled": True, "check_status": CheckStatus.PASS},
        "x_frame_options": {"enabled": True, "check_status": CheckStatus.PASS},
        "x_content_type_options": {"enabled": True, "check_status": CheckStatus.PASS},
    }

    with patch.object(inspector, "_build_verified_ssl_context", return_value=fake_ctx):
        with patch.object(inspector, "_create_connected_socket", return_value=fake_raw_sock):
            with patch.object(inspector, "_probe_protocol_matrix", return_value=failed_matrix):
                with patch.object(inspector, "_probe_legacy_ciphers", return_value=failed_legacy):
                    with patch.object(inspector, "_check_security_headers", return_value=good_headers):
                        res, err = inspector.inspect(
                            "example.com",
                            check_ocsp=False,
                            check_crl=False,
                            check_caa=False,
                        )
    assert err is None
    assert res["protocols"]["check_status"] == CheckStatus.ERROR
    assert res["legacy_ciphers"]["check_status"] == CheckStatus.ERROR
    assert res["security_evaluation"]["grade"] == "A"


def test_smtp_starttls_ipv6_ehlo_and_error_rejection():
    fake_sock = MagicMock()
    responses = iter([
        b"220 mail.example.com ESMTP\r\n",
        b"250-mail.example.com\r\n250 STARTTLS\r\n",
        b"220 Ready to start TLS\r\n",
    ])
    buf = bytearray()

    def _recv(n):
        if not buf:
            try:
                buf.extend(next(responses))
            except StopIteration:
                return b""
        chunk = bytes(buf[:n])
        del buf[:n]
        return chunk

    fake_sock.recv.side_effect = _recv
    sslpy.perform_starttls(fake_sock, "smtp", "2001:db8::1", timeout=5)
    sent_cmds = b"".join(call[0][0] for call in fake_sock.sendall.call_args_list).decode("latin1")
    assert "EHLO [IPv6:2001:db8::1]\r\n" in sent_cmds

    # Reject non-220 banner
    bad_sock = MagicMock()
    bad_buf = bytearray(b"421 Service unavailable\r\n")
    bad_sock.recv.side_effect = lambda n: bytes([bad_buf.pop(0)]) if bad_buf else b""
    with pytest.raises(ssl.SSLError):
        sslpy.perform_starttls(bad_sock, "smtp", "mail.example.com", timeout=5)


def test_parse_target_edge_cases_and_idn_sni():
    assert parse_target("https://example.com:99999") == ("example.com", 443)
    assert parse_target("https://") is None
    assert sslpy._normalize_host_ascii("münchen.de") == "xn--mnchen-3ya.de"
    assert sslpy._normalize_host_ascii("[2001:db8::1]") == "2001:db8::1"

    inspector = SSLCertInspector()
    cli = SSLPyCLI(inspector)
    with patch.object(inspector, "inspect", return_value=({}, "mocked")) as mock_inspect:
        cli.inspect_target("münchen.de", sni="bücher.example")
    mock_inspect.assert_called_once()
    assert mock_inspect.call_args[0][0] == "xn--mnchen-3ya.de"
    assert mock_inspect.call_args[1]["sni"] == "xn--bcher-kva.example"


def test_proxy_credentials_redacted_in_output():
    redacted = sslpy.sanitize_proxy_url("http://alice:supersecret@proxy.example:8080")
    assert redacted == "http://proxy.example:8080"
    assert "alice" not in redacted
    assert "supersecret" not in redacted
    assert sslpy.sanitize_proxy_url("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    assert sslpy.sanitize_proxy_url("alice:secret@[2001:db8::1]:3128") == "[2001:db8::1]:3128"



