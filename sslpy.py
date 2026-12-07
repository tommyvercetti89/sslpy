#!/usr/bin/env python3
"""
sslpy - Kapsamlı SSL/TLS Sertifika Güvenlik ve Denetim Aracı
Advanced Cross-Platform SSL/TLS Certificate Security Inspector
"""

import socket
import ssl
import sys
import os
import json
import csv
import base64
import html
import http.client
import ipaddress
import re
import argparse
import datetime
import urllib.request
import urllib.parse
from typing import Dict, Any, Optional, Tuple, List
import concurrent.futures
import platform
import time
import warnings

# ssl.TLSVersion.TLSv1 vb. deprecation uyarılarını CLI çıktısını kirletmemesi için filtrele
warnings.filterwarnings('ignore', category=DeprecationWarning)

try:
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

from cryptography import x509
from cryptography.x509 import ocsp
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, ed25519, ed448, padding
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID, ExtensionOID, ExtendedKeyUsageOID, SignatureAlgorithmOID
import idna

# Windows cp1254 ve diğer terminallerde Unicode/Emoji desteği için UTF-8 reconfigure
try:
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass


class Colors:
    """Terminal renk kodları (ANSI)"""
    RESET = "\033[0m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_YELLOW = "\033[43m"
    BG_BLUE = "\033[44m"

    @classmethod
    def disable(cls):
        """Renkleri devre dışı bırak"""
        for attr in dir(cls):
            if not attr.startswith('_') and isinstance(getattr(cls, attr), str):
                setattr(cls, attr, "")


def setup_terminal_colors(no_color: bool = False):
    """Windows ve POSIX sistemlerde renkleri etkinleştirir veya kapatır"""
    if no_color or os.environ.get("NO_COLOR"):
        Colors.disable()
        return

    if platform.system() == 'Windows':
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            h_stdout = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_ulong()
            if kernel32.GetConsoleMode(h_stdout, ctypes.byref(mode)):
                ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
                kernel32.SetConsoleMode(h_stdout, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
        except Exception:
            Colors.disable()


STARTTLS_DEFAULT_PORTS = {
    'smtp': 587,
    'imap': 143,
    'pop3': 110,
    'ftp': 21,
    'ldap': 389
}


class CheckStatus:
    """Denetim durum sabitleri"""
    PASS = "PASS"
    FAIL = "FAIL"
    SKIPPED = "SKIPPED"
    ERROR = "ERROR"
    NOT_APPLICABLE = "NOT_APPLICABLE"


CAA_DOMAIN_TO_CA: Dict[str, str] = {
    'letsencrypt.org': 'letsencrypt',
    'pki.goog': 'google',
    'google.com': 'google',
    'digicert.com': 'digicert',
    'geotrust.com': 'digicert',
    'thawte.com': 'digicert',
    'rapidssl.com': 'digicert',
    'quovadisglobal.com': 'digicert',
    'sectigo.com': 'sectigo',
    'comodoca.com': 'sectigo',
    'usertrust.com': 'sectigo',
    'trust-provider.com': 'sectigo',
    'zerossl.com': 'sectigo',
    'globalsign.com': 'globalsign',
    'amazontrust.com': 'amazon',
    'amazon.com': 'amazon',
    'amazonaws.com': 'amazon',
    'awstrust.com': 'amazon',
    'godaddy.com': 'godaddy',
    'starfieldtech.com': 'godaddy',
    'entrust.net': 'entrust',
    'entrust.com': 'entrust',
    'buypass.com': 'buypass',
    'certum.pl': 'certum',
    'ssl.com': 'sslcom',
    'actalis.it': 'actalis',
    'identrust.com': 'identrust',
    'harica.gr': 'harica',
    'cloudflare.com': 'cloudflare',
    'microsoft.com': 'microsoft',
    'apple.com': 'apple',
    'swisssign.com': 'swisssign',
    'd-trust.net': 'dtrust',
    'telesec.de': 'telesec',
    'certigna.fr': 'certigna',
}

ISSUER_NAME_TO_CA: Dict[str, str] = {
    'let s encrypt': 'letsencrypt',
    'letsencrypt': 'letsencrypt',
    'internet security research group': 'letsencrypt',
    'isrg': 'letsencrypt',
    'google trust services': 'google',
    'google trust services llc': 'google',
    'google trust services ltd': 'google',
    'digicert inc': 'digicert',
    'digicert': 'digicert',
    'geotrust inc': 'digicert',
    'geotrust': 'digicert',
    'thawte inc': 'digicert',
    'thawte': 'digicert',
    'rapidssl': 'digicert',
    'quovadis limited': 'digicert',
    'sectigo limited': 'sectigo',
    'sectigo': 'sectigo',
    'comodo ca limited': 'sectigo',
    'the usertrust network': 'sectigo',
    'usertrust': 'sectigo',
    'zerossl': 'sectigo',
    'globalsign nv sa': 'globalsign',
    'globalsign': 'globalsign',
    'amazon': 'amazon',
    'amazon trust services': 'amazon',
    'godaddy com inc': 'godaddy',
    'godaddy': 'godaddy',
    'go daddy group inc': 'godaddy',
    'the go daddy group inc': 'godaddy',
    'starfield technologies inc': 'godaddy',
    'entrust inc': 'entrust',
    'entrust': 'entrust',
    'buypass as': 'buypass',
    'buypass': 'buypass',
    'asseco data systems s a': 'certum',
    'unizeto technologies s a': 'certum',
    'certum': 'certum',
    'ssl corporation': 'sslcom',
    'ssl corp': 'sslcom',
    'ssl com': 'sslcom',
    'actalis s p a': 'actalis',
    'actalis': 'actalis',
    'identrust': 'identrust',
    'hellenic academic and research institutions ca': 'harica',
    'harica': 'harica',
    'cloudflare inc': 'cloudflare',
    'microsoft corporation': 'microsoft',
    'apple inc': 'apple',
    'swisssign ag': 'swisssign',
    'd trust gmbh': 'dtrust',
    't systems international gmbh': 'telesec',
    'dhimyotis': 'certigna',
    'certigna': 'certigna',
}


def _normalize_ca_identifier(value: str) -> str:
    """CA adını noktalama işaretlerinden ve fazla boşluklardan arındırarak normalize eder."""
    cleaned = re.sub(r"[^a-z0-9]+", " ", value.lower()).strip()
    return re.sub(r"\s+", " ", cleaned)


def _normalize_host_ascii(host: str) -> str:
    """Alan adını IDN punycode biçimine çevirir; IPv4/IPv6 literallerini köşeli parantezsiz korur."""
    clean = host.strip().replace("\r", "").replace("\n", "").strip("[]")
    if not clean:
        return ""
    try:
        ipaddress.ip_address(clean)
        return clean
    except ValueError:
        pass
    try:
        return idna.encode(clean).decode("ascii")
    except Exception:
        return clean


def _ensure_utc(dt: Optional[datetime.datetime]) -> Optional[datetime.datetime]:
    """Datetime nesnesini timezone-aware UTC biçimine dönüştürür."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _get_utc_datetime(obj: Any, utc_attr: str, legacy_attr: str) -> Optional[datetime.datetime]:
    """cryptography 41 ve 42+ sürümleri arasında UTC datetime alanlarını uyumlu şekilde okur."""
    if hasattr(obj, utc_attr):
        dt = getattr(obj, utc_attr)
    else:
        dt = getattr(obj, legacy_attr, None)
    return _ensure_utc(dt)


def resolve_host_addresses(hostname: str, port: int = 443) -> List[str]:
    """
    Hedef alan adını veya IP literalini IPv4 ve IPv6 uyumlu olarak çözer.
    Tekrarlanan adresleri eler ve sırayı korur.
    """
    clean_host = hostname.strip().replace("\r", "").replace("\n", "")
    if clean_host.startswith("[") and clean_host.endswith("]"):
        clean_host = clean_host[1:-1]

    try:
        ip_obj = ipaddress.ip_address(clean_host)
        return [str(ip_obj)]
    except ValueError:
        pass

    addr_infos = socket.getaddrinfo(clean_host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
    seen = set()
    addresses: List[str] = []
    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = sockaddr[0]
        if ip_str and ip_str not in seen:
            seen.add(ip_str)
            addresses.append(ip_str)

    if not addresses:
        raise socket.gaierror(f"'{clean_host}' için IP adresi çözümlenemedi")
    return addresses


def sanitize_proxy_url(proxy_url: Optional[str]) -> Optional[str]:
    """Proxy URL'sindeki kullanıcı adı/parola bilgilerini raporlama öncesinde temizler."""
    if not proxy_url:
        return proxy_url
    raw = proxy_url.strip()
    has_scheme = "://" in raw
    parsed = urllib.parse.urlparse(raw if has_scheme else f"http://{raw}")
    if parsed.username is None and parsed.password is None:
        return raw
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = f"{host}:{port}" if port else host
    if has_scheme:
        return urllib.parse.urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))
    return netloc


def create_client_socket(
    target_host: str,
    target_port: int,
    timeout: int = 5,
    proxy_url: Optional[str] = None
) -> socket.socket:
    """
    Hedef sunucuya doğrudan veya HTTP CONNECT Proxy üzerinden tünel açarak TCP soketi oluşturur.
    IPv4 ve IPv6 hedeflerini destekler; CRLF ve başlık enjeksiyonlarına karşı hedef bilgilerini temizler.
    """
    clean_host = target_host.strip().replace("\r", "").replace("\n", "")
    raw_host = clean_host[1:-1] if (clean_host.startswith("[") and clean_host.endswith("]")) else clean_host
    if not proxy_url:
        return socket.create_connection((raw_host, target_port), timeout=timeout)

    parsed = urllib.parse.urlparse(proxy_url if "://" in proxy_url else f"http://{proxy_url}")
    proxy_host = parsed.hostname
    proxy_port = parsed.port or 8080

    if not proxy_host:
        raise ValueError(f"Geçersiz proxy adresi: {proxy_url}")

    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    connect_host = f"[{raw_host}]" if ":" in raw_host else raw_host
    connect_req = f"CONNECT {connect_host}:{target_port} HTTP/1.1\r\nHost: {connect_host}:{target_port}\r\n"
    if parsed.username and parsed.password:
        user_clean = parsed.username.replace("\r", "").replace("\n", "")
        pass_clean = parsed.password.replace("\r", "").replace("\n", "")
        creds = f"{user_clean}:{pass_clean}".encode("utf-8")
        auth = base64.b64encode(creds).decode("ascii")
        connect_req += f"Proxy-Authorization: Basic {auth}\r\n"
    connect_req += "User-Agent: sslpy/2.0\r\n\r\n"
    sock.sendall(connect_req.encode("latin1"))

    resp_bytes = b""
    sock.settimeout(timeout)
    max_header_size = 65536  # OOM ve DoS önleme
    while b"\r\n\r\n" not in resp_bytes:
        chunk = sock.recv(1024)
        if not chunk:
            sock.close()
            raise ConnectionError("Proxy bağlantısı beklenmedik şekilde kapandı.")
        resp_bytes += chunk
        if len(resp_bytes) > max_header_size:
            sock.close()
            raise ConnectionError("HTTP CONNECT Proxy yanıt başlığı çok büyük (OOM koruması).")

    headers_part = resp_bytes.split(b"\r\n\r\n")[0]
    status_line = headers_part.split(b"\r\n")[0].decode("latin1", errors="replace")
    if " 200 " not in status_line and not status_line.endswith(" 200"):
        sock.close()
        raise ConnectionError(f"HTTP CONNECT Proxy hatası: {status_line}")

    return sock


def perform_starttls(sock: socket.socket, protocol: str, hostname: str, timeout: int = 5) -> None:
    """
    TLS el sıkışması öncesinde STARTTLS (SMTP, IMAP, POP3, FTP, LDAP) protokol komutlarını yürütür.
    Protokol enjeksiyonu ve DoS tampon taşmalarına karşı sınırlı okuma yapar.
    """
    proto = protocol.lower().strip()
    clean_hostname = hostname.strip().replace("\r", "").replace("\n", "")
    sock.settimeout(timeout)

    def _recv_line() -> str:
        buf = b""
        max_line_len = 4096  # Sonsuz satır tamponu DoS engeli
        while not buf.endswith(b"\n") and len(buf) < max_line_len:
            ch = sock.recv(1)
            if not ch:
                break
            buf += ch
        return buf.decode("latin1", errors="replace")

    def _recv_until_code(end_code_prefix: str) -> str:
        all_lines = []
        max_lines = 100  # Sonsuz döngü engeli
        for _ in range(max_lines):
            line = _recv_line()
            if not line:
                break
            all_lines.append(line)
            if len(line) >= 4 and line[:3] == end_code_prefix and line[3] in (' ', '\r', '\n'):
                break
            elif len(line) >= 3 and line[:3] == end_code_prefix and len(line.strip()) == 3:
                break
        return "".join(all_lines)

    if proto == 'smtp':
        # 1. 220 banner
        banner = _recv_until_code('220')
        if not any(line.startswith('220') for line in banner.splitlines()):
            raise ssl.SSLError(f"SMTP geçersiz banner: {banner.strip()}")
        # 2. EHLO (RFC 5321 IPv4/IPv6 adres literali biçimlendirmesi)
        raw_ehlo = clean_hostname.strip('[]')
        ehlo_host = raw_ehlo
        try:
            ip_obj = ipaddress.ip_address(raw_ehlo)
            ehlo_host = f"[IPv6:{ip_obj}]" if ip_obj.version == 6 else f"[{ip_obj}]"
        except ValueError:
            pass
        sock.sendall(f"EHLO {ehlo_host}\r\n".encode("latin1"))
        # 3. 250 response
        ehlo_resp = _recv_until_code('250')
        if not any(line.startswith('250') for line in ehlo_resp.splitlines()):
            raise ssl.SSLError(f"SMTP EHLO reddedildi: {ehlo_resp.strip()}")
        # 4. STARTTLS
        sock.sendall(b"STARTTLS\r\n")
        # 5. 220 TLS ready
        resp = _recv_line()
        if not resp.startswith('220'):
            raise ssl.SSLError(f"SMTP STARTTLS reddedildi: {resp.strip()}")

    elif proto == 'imap':
        # 1. * OK banner
        banner_lines = 0
        while banner_lines < 50:
            line = _recv_line()
            banner_lines += 1
            if not line or line.startswith('* OK'):
                break
        # 2. a001 STARTTLS
        sock.sendall(b"a001 STARTTLS\r\n")
        # 3. a001 OK response bekle
        resp_lines = 0
        while resp_lines < 50:
            line = _recv_line()
            resp_lines += 1
            if not line:
                raise ssl.SSLError("IMAP sunucusundan yanıt alınamadı")
            if line.startswith('a001 OK'):
                break
            elif line.startswith('a001 NO') or line.startswith('a001 BAD'):
                raise ssl.SSLError(f"IMAP STARTTLS reddedildi: {line.strip()}")

    elif proto == 'pop3':
        # 1. +OK banner
        line = _recv_line()
        if not line.startswith('+OK'):
            raise ssl.SSLError(f"POP3 geçersiz banner: {line.strip()}")
        # 2. STLS
        sock.sendall(b"STLS\r\n")
        # 3. +OK response bekle
        resp = _recv_line()
        if not resp.startswith('+OK'):
            raise ssl.SSLError(f"POP3 STLS reddedildi: {resp.strip()}")

    elif proto == 'ftp':
        # 1. 220 banner
        _recv_until_code('220')
        # 2. AUTH TLS
        sock.sendall(b"AUTH TLS\r\n")
        resp = _recv_line()
        if not resp.startswith('234'):
            sock.sendall(b"AUTH SSL\r\n")
            resp2 = _recv_line()
            if not resp2.startswith('234'):
                raise ssl.SSLError(f"FTP AUTH TLS/SSL reddedildi: {resp.strip()} / {resp2.strip()}")

    elif proto == 'ldap':
        # RFC 4511 / RFC 2830 StartTLS Extended Request ASN.1 BER payload
        ldap_starttls_req = b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037"
        sock.sendall(ldap_starttls_req)
        resp = sock.recv(1024)
        if not resp or len(resp) < 7:
            raise ssl.SSLError("LDAP StartTLS yanıt vermedi")
        if resp[0] != 0x30 or b"\x0a\x01\x00" not in resp:
            raise ssl.SSLError("LDAP StartTLS sunucu tarafından reddedildi")
    else:
        raise ValueError(f"Desteklenmeyen STARTTLS protokolü: {protocol}. Desteklenenler: smtp, imap, pop3, ftp, ldap")


class SSLCertInspector:
    """Gelişmiş SSL/TLS Sertifika ve Güvenlik Denetleyicisi"""

    def __init__(self, timeout: int = 5, proxy: Optional[str] = None, ca_bundle: Optional[str] = None):
        self.timeout = timeout
        self.proxy = proxy
        self.ca_bundle = ca_bundle
        self.backend = default_backend()

    def _create_connected_socket(
        self,
        host: str,
        port: int,
        timeout: Optional[int] = None,
        starttls: Optional[str] = None
    ) -> socket.socket:
        t = timeout or self.timeout
        sock = create_client_socket(host, port, timeout=t, proxy_url=self.proxy)
        if starttls:
            try:
                perform_starttls(sock, starttls, host, timeout=t)
            except Exception:
                sock.close()
                raise
        return sock

    def _build_verified_ssl_context(self) -> ssl.SSLContext:
        """
        Güven doğrulamalı SSLContext oluşturur.
        Özel CA paketi (--ca-bundle) verilmişse yüklenmesini zorunlu kılar;
        başarısız olursa sessizce sistem CA deposuna geri düşmez.
        """
        if self.ca_bundle is not None:
            bundle_path = str(self.ca_bundle).strip()
            if not bundle_path or not os.path.isfile(bundle_path):
                raise ValueError(f"Özel CA paketi bulunamadı veya geçerli bir dosya değil: '{self.ca_bundle}'")
            try:
                ctx = ssl.create_default_context(cafile=bundle_path)
            except Exception as e:
                raise ValueError(f"Özel CA paketi yüklenemedi ('{self.ca_bundle}'): {e}") from e
            try:
                ca_certs = ctx.get_ca_certs(binary_form=True)
            except Exception:
                ca_certs = []
            if not ca_certs:
                raise ValueError(f"Özel CA paketi geçerli bir X.509 sertifikası içermiyor: '{self.ca_bundle}'")
            return ctx
        return ssl.create_default_context()

    def _parse_certs_from_bytes(self, data: bytes) -> List[x509.Certificate]:
        """DER, PEM veya PKCS#7 biçimindeki ham veriden X.509 sertifikalarını ayrıştırır."""
        certs: List[x509.Certificate] = []
        if not data:
            return certs
        try:
            certs.append(x509.load_der_x509_certificate(data, self.backend))
            return certs
        except Exception:
            pass
        if b"-----BEGIN" in data:
            try:
                if hasattr(x509, "load_pem_x509_certificates"):
                    pem_certs = x509.load_pem_x509_certificates(data)
                    if pem_certs:
                        return pem_certs
            except Exception:
                pass
            try:
                certs.append(x509.load_pem_x509_certificate(data, self.backend))
                return certs
            except Exception:
                pass
            try:
                p7_certs = pkcs7.load_pem_pkcs7_certificates(data)
                if p7_certs:
                    return p7_certs
            except Exception:
                pass
        try:
            p7_certs = pkcs7.load_der_pkcs7_certificates(data)
            if p7_certs:
                return p7_certs
        except Exception:
            pass
        return certs

    def _reconstruct_chain_from_leaf(
        self,
        leaf_der: bytes,
        ssl_ctx: Optional[ssl.SSLContext] = None
    ) -> List[bytes]:
        """
        Python 3.8-3.12 uyumluluğu için getpeercert(binary_form=True) üzerinden
        yerel güven deposu ve AIA (caIssuers) kullanarak sertifika zincirini oluşturur.
        """
        chain_ders: List[bytes] = [leaf_der]
        try:
            current = x509.load_der_x509_certificate(leaf_der, self.backend)
        except Exception:
            return chain_ders

        local_candidates: List[x509.Certificate] = []
        if ssl_ctx is not None and hasattr(ssl_ctx, "get_ca_certs"):
            try:
                for ca_der in ssl_ctx.get_ca_certs(binary_form=True):
                    try:
                        local_candidates.append(x509.load_der_x509_certificate(ca_der, self.backend))
                    except Exception:
                        continue
            except Exception:
                pass

        seen_fps = {current.fingerprint(hashes.SHA256())}
        for _ in range(5):
            if current.subject == current.issuer:
                break

            matched_issuer: Optional[x509.Certificate] = None
            for cand in local_candidates:
                fp = cand.fingerprint(hashes.SHA256())
                if fp in seen_fps or cand.subject != current.issuer:
                    continue
                try:
                    current.verify_directly_issued_by(cand)
                    matched_issuer = cand
                    break
                except Exception:
                    continue

            if matched_issuer is None:
                aia_urls: List[str] = []
                try:
                    aia = current.extensions.get_extension_for_oid(
                        ExtensionOID.AUTHORITY_INFORMATION_ACCESS
                    ).value
                    for desc in aia:
                        if desc.access_method == x509.AuthorityInformationAccessOID.CA_ISSUERS:
                            u = str(desc.access_location.value).strip()
                            if u.startswith(("http://", "https://")):
                                aia_urls.append(u)
                except Exception:
                    pass

                for aia_url in aia_urls:
                    try:
                        req = urllib.request.Request(aia_url, headers={"User-Agent": "sslpy/2.0"})
                        handlers = []
                        if self.proxy:
                            handlers.append(urllib.request.ProxyHandler({"http": self.proxy, "https": self.proxy}))
                        opener = urllib.request.build_opener(*handlers)
                        with opener.open(req, timeout=min(3, self.timeout)) as resp:
                            raw_data = resp.read(1024 * 1024)
                        for cand in self._parse_certs_from_bytes(raw_data):
                            fp = cand.fingerprint(hashes.SHA256())
                            if fp in seen_fps or cand.subject != current.issuer:
                                continue
                            try:
                                current.verify_directly_issued_by(cand)
                                matched_issuer = cand
                                break
                            except Exception:
                                continue
                        if matched_issuer is not None:
                            break
                    except Exception:
                        continue

            if matched_issuer is None:
                break

            seen_fps.add(matched_issuer.fingerprint(hashes.SHA256()))
            chain_ders.append(matched_issuer.public_bytes(serialization.Encoding.DER))
            current = matched_issuer

        return chain_ders

    def _get_peer_chain_ders(
        self,
        ssock: Any,
        verified: bool,
        ssl_ctx: Optional[ssl.SSLContext] = None
    ) -> Tuple[List[bytes], str]:
        """
        Python 3.13+ (get_verified_chain/get_unverified_chain) ve Python 3.8-3.12
        (getpeercert(binary_form=True) + zincir yeniden oluşturma) ile uyumlu zincir alımı.
        """
        if verified and hasattr(ssock, "get_verified_chain"):
            chain = ssock.get_verified_chain()
            if chain:
                return [bytes(c) for c in chain], "verified_chain"
        elif not verified and hasattr(ssock, "get_unverified_chain"):
            chain = ssock.get_unverified_chain()
            if chain:
                return [bytes(c) for c in chain], "unverified_chain"

        leaf_der = ssock.getpeercert(binary_form=True)
        if not leaf_der:
            return [], "peercert_fallback"
        return self._reconstruct_chain_from_leaf(bytes(leaf_der), ssl_ctx=ssl_ctx), "peercert_fallback"

    @staticmethod
    def _find_verified_issuer(
        leaf_cert: x509.Certificate,
        chain_certs: List[x509.Certificate]
    ) -> Optional[x509.Certificate]:
        """
        Zincir sırasına körü körüne güvenmeden yaprak sertifikayı doğrudan imzaladığı
        kriptografik olarak doğrulanan düzenleyici (Issuer) sertifikayı bulur.
        """
        leaf_fp = leaf_cert.fingerprint(hashes.SHA256())
        for cand in chain_certs:
            if cand.fingerprint(hashes.SHA256()) == leaf_fp:
                continue
            if cand.subject != leaf_cert.issuer:
                continue
            try:
                leaf_cert.verify_directly_issued_by(cand)
                return cand
            except Exception:
                continue

        if leaf_cert.subject == leaf_cert.issuer:
            try:
                leaf_cert.verify_directly_issued_by(leaf_cert)
                return leaf_cert
            except Exception:
                return None
        return None

    def inspect(
        self,
        hostname: str,
        port: int = 443,
        no_verify: bool = False,
        check_ocsp: bool = True,
        check_hsts: bool = True,
        check_matrix: bool = True,
        starttls: Optional[str] = None,
        sni: Optional[str] = None,
        check_caa: bool = True,
        check_crl: bool = True,
        check_headers: bool = False
    ) -> Tuple[Dict[str, Any], Optional[str]]:
        """
        Belirtilen domain için SSL/TLS sertifikasını, sertifika güven zincirini,
        OCSP/CRL iptal durumunu, DNS CAA, HSTS/Güvenlik başlıklarını ve protokol matrisini denetler.
        """
        verified_ctx: Optional[ssl.SSLContext] = None
        if not no_verify:
            try:
                verified_ctx = self._build_verified_ssl_context()
            except ValueError as e:
                return {}, str(e)

        # IPv4 / IPv6 Uyumlu Adres Çözümleme
        ip_address = None
        resolved_ips: List[str] = []
        try:
            resolved_ips = resolve_host_addresses(hostname, port)
            ip_address = resolved_ips[0]
        except socket.gaierror:
            if self.proxy:
                ip_address = "Proxy Aracılığıyla"
            else:
                return {}, f"DNS çözümleme hatası: '{hostname}' adresi bulunamadı"
        except Exception as e:
            if self.proxy:
                ip_address = "Proxy Aracılığıyla"
            else:
                return {}, f"Ağ hatası: {str(e)}"

        # Sertifika ve Zincir Çekme
        is_trusted: Optional[bool] = True
        trust_error = None
        chain_ders: List[bytes] = []
        chain_source = "unknown"
        cipher_info = None
        ssl_version = None
        selected_alpn = None
        clean_connect_host = _normalize_host_ascii(hostname)
        server_name = _normalize_host_ascii(sni) if sni else clean_connect_host

        def _capture_peer_ip(ssock_obj: Any) -> None:
            nonlocal ip_address
            if self.proxy:
                return
            try:
                peer = ssock_obj.getpeername()
                if isinstance(peer, tuple) and peer and isinstance(peer[0], str):
                    ip_address = peer[0]
            except Exception:
                pass

        if no_verify:
            is_trusted = None
            trust_error = "Doğrulama kullanıcı tarafından atlandı (--no-verify)"
            unverified_ctx = ssl.create_default_context()
            unverified_ctx.check_hostname = False
            unverified_ctx.verify_mode = ssl.CERT_NONE
            try:
                unverified_ctx.set_ciphers('ALL:@SECLEVEL=0')
                unverified_ctx.minimum_version = ssl.TLSVersion.TLSv1
            except Exception:
                pass
            try:
                unverified_ctx.set_alpn_protocols(['h2', 'http/1.1'])
            except Exception:
                pass
            try:
                with self._create_connected_socket(hostname, port, timeout=self.timeout, starttls=starttls) as sock:
                    with unverified_ctx.wrap_socket(sock, server_hostname=server_name) as ssock:
                        chain_ders, chain_source = self._get_peer_chain_ders(ssock, verified=False, ssl_ctx=unverified_ctx)
                        cipher_info = ssock.cipher()
                        ssl_version = ssock.version()
                        _capture_peer_ip(ssock)
                        try:
                            selected_alpn = ssock.selected_alpn_protocol()
                        except Exception:
                            selected_alpn = None
            except socket.timeout:
                return {}, f"Bağlantı zaman aşımı ({hostname}:{port} yanıt vermedi)"
            except ConnectionRefusedError:
                return {}, f"Bağlantı reddedildi ({hostname}:{port})"
            except Exception as e:
                return {}, f"SSL/TLS bağlantı hatası: {str(e)}"
        else:
            # Standart güven doğrulamalı bağlantı (Kök CA ve Hostname kontrolü)
            assert verified_ctx is not None
            try:
                verified_ctx.set_alpn_protocols(['h2', 'http/1.1'])
            except Exception:
                pass
            try:
                with self._create_connected_socket(hostname, port, timeout=self.timeout, starttls=starttls) as sock:
                    with verified_ctx.wrap_socket(sock, server_hostname=server_name) as ssock:
                        chain_ders, chain_source = self._get_peer_chain_ders(ssock, verified=True, ssl_ctx=verified_ctx)
                        cipher_info = ssock.cipher()
                        ssl_version = ssock.version()
                        _capture_peer_ip(ssock)
                        try:
                            selected_alpn = ssock.selected_alpn_protocol()
                        except Exception:
                            selected_alpn = None
            except ssl.SSLCertVerificationError as e:
                is_trusted = False
                trust_error = e.verify_message or str(e)
                # Güven doğrulaması başarısız olduysa sertifika detaylarını analiz etmek için CERT_NONE ile bağlan
                fallback_ctx = ssl.create_default_context()
                fallback_ctx.check_hostname = False
                fallback_ctx.verify_mode = ssl.CERT_NONE
                try:
                    fallback_ctx.set_ciphers('ALL:@SECLEVEL=0')
                    fallback_ctx.minimum_version = ssl.TLSVersion.TLSv1
                except Exception:
                    pass
                try:
                    fallback_ctx.set_alpn_protocols(['h2', 'http/1.1'])
                except Exception:
                    pass
                try:
                    with self._create_connected_socket(hostname, port, timeout=self.timeout, starttls=starttls) as sock:
                        with fallback_ctx.wrap_socket(sock, server_hostname=server_name) as ssock:
                            chain_ders, chain_source = self._get_peer_chain_ders(ssock, verified=False, ssl_ctx=verified_ctx)
                            cipher_info = ssock.cipher()
                            ssl_version = ssock.version()
                            _capture_peer_ip(ssock)
                            try:
                                selected_alpn = ssock.selected_alpn_protocol()
                            except Exception:
                                selected_alpn = None
                except Exception as fb_err:
                    return {}, f"Sertifika doğrulanamadı ve detaylar alınamadı: {str(fb_err)}"
            except socket.timeout:
                return {}, f"Bağlantı zaman aşımı ({hostname}:{port} yanıt vermedi)"
            except ConnectionRefusedError:
                return {}, f"Bağlantı reddedildi ({hostname}:{port})"
            except ssl.SSLError as e:
                # Sunucu modern güvenli TLS sürümlerini reddetmiş olabilir (örn. sadece TLS 1.0/1.1 destekleyen eski sunucu)
                # İnceleme yapabilmek için eski TLS bağlamıyla fallback dene
                legacy_ctx = ssl.create_default_context()
                legacy_ctx.check_hostname = False
                legacy_ctx.verify_mode = ssl.CERT_NONE
                try:
                    legacy_ctx.set_ciphers('ALL:@SECLEVEL=0')
                    legacy_ctx.minimum_version = ssl.TLSVersion.TLSv1
                    legacy_ctx.set_alpn_protocols(['h2', 'http/1.1'])
                except Exception:
                    pass
                try:
                    with self._create_connected_socket(hostname, port, timeout=self.timeout, starttls=starttls) as sock:
                        with legacy_ctx.wrap_socket(sock, server_hostname=server_name) as ssock:
                            chain_ders, chain_source = self._get_peer_chain_ders(ssock, verified=False, ssl_ctx=verified_ctx)
                            cipher_info = ssock.cipher()
                            ssl_version = ssock.version()
                            is_trusted = False
                            trust_error = f"Sunucu modern TLS bağlantısını reddetti, yalnızca eski {ssl_version} ile yanıt verdi"
                            _capture_peer_ip(ssock)
                            try:
                                selected_alpn = ssock.selected_alpn_protocol()
                            except Exception:
                                selected_alpn = None
                except Exception:
                    return {}, f"SSL protokol hatası: {str(e)}"
            except Exception as e:
                return {}, f"Beklenmeyen hata: {str(e)}"

        if not chain_ders:
            return {}, "Sunucu hiçbir SSL/TLS sertifikası sağlamadı"

        # Sertifikaları parse et
        chain_certs: List[x509.Certificate] = []
        for c_der in chain_ders:
            try:
                chain_certs.append(x509.load_der_x509_certificate(c_der, self.backend))
            except Exception:
                pass

        if not chain_certs:
            return {}, "Sertifikalar okunamadı veya bozuk"

        leaf_cert = chain_certs[0]
        leaf_der = chain_ders[0]
        issuer_cert = self._find_verified_issuer(leaf_cert, chain_certs)

        # 1. Temel Sertifika Detayları
        cert_info = self._extract_leaf_info(leaf_cert, leaf_der)
        cert_info['domain'] = hostname
        cert_info['port'] = port
        cert_info['ip_address'] = ip_address
        cert_info['resolved_ips'] = resolved_ips
        cert_info['chain_source'] = chain_source
        cert_info['ssl_version'] = ssl_version
        cert_info['starttls'] = starttls
        cert_info['sni'] = sni
        cert_info['proxy'] = sanitize_proxy_url(self.proxy)
        cert_info['cipher'] = {
            'name': cipher_info[0] if cipher_info else 'N/A',
            'protocol': cipher_info[1] if cipher_info else 'N/A',
            'bits': cipher_info[2] if cipher_info else 0
        }

        # ALPN Bilgisi
        cert_info['alpn'] = {
            'supported': bool(selected_alpn),
            'selected': selected_alpn or 'Yok',
            'status': f"HTTP/2 ({selected_alpn}) Aktif" if selected_alpn == 'h2' else (f"Seçilen: {selected_alpn}" if selected_alpn else "ALPN Desteklenmiyor / Belirtilmedi")
        }

        # Cipher Detaylı Kriptografik Analizi & PFS
        cert_info['cipher_details'] = self._analyze_cipher(
            cipher_info[0] if cipher_info else '',
            ssl_version or '',
            cipher_info[2] if cipher_info else 0
        )

        # 2. Güven ve Doğrulama Durumu
        cert_info['trust'] = {
            'is_trusted': is_trusted,
            'check_status': CheckStatus.PASS if is_trusted is True else (CheckStatus.FAIL if is_trusted is False else CheckStatus.SKIPPED),
            'status_text': "GÜVENİLİR" if is_trusted is True else ("DOĞRULANAMADI / GÜVENSİZ" if is_trusted is False else "DOĞRULAMA ATLANDI"),
            'error': trust_error
        }

        # 3. Sertifika Güven Zinciri Analizi (Chain Analysis)
        cert_info['chain'] = self._extract_chain_info(chain_certs)

        # 4. Certificate Transparency (CT) Denetimi
        cert_info['certificate_transparency'] = self._check_certificate_transparency(leaf_cert)

        # 5. OCSP İptal Durumu Denetimi
        if check_ocsp:
            cert_info['ocsp'] = self._check_ocsp(leaf_cert, issuer_cert)
        else:
            cert_info['ocsp'] = {
                'status': 'SKIPPED',
                'check_status': CheckStatus.SKIPPED,
                'verified': False,
                'message': 'OCSP kontrolü atlandı (--no-ocsp)'
            }

        # 5b. CRL İptal Durumu Denetimi
        if check_crl:
            cert_info['crl'] = self._check_crl(leaf_cert, issuer_cert=issuer_cert, chain_certs=chain_certs)
        else:
            cert_info['crl'] = {
                'status': 'SKIPPED',
                'check_status': CheckStatus.SKIPPED,
                'verified': False,
                'message': 'CRL kontrolü atlandı (--no-crl)'
            }

        # 5c. DNS CAA Kayıtları Denetimi (RFC 6844 / RFC 8659)
        if check_caa:
            caa_domain = sni or hostname
            issuer_org = cert_info.get('issuer', {}).get('organization') or ''
            issuer_cn = cert_info.get('issuer', {}).get('common_name') or ''
            issuer_name = issuer_org or issuer_cn
            is_wildcard = self._is_wildcard_cert_for_domain(cert_info, caa_domain)
            cert_info['caa'] = self._check_caa_records(
                caa_domain,
                issuer_name,
                is_wildcard=is_wildcard,
                issuer_cn=issuer_cn
            )
        else:
            cert_info['caa'] = {
                'status': 'SKIPPED',
                'check_status': CheckStatus.SKIPPED,
                'supported': False,
                'matched': None,
                'message': 'CAA kontrolü atlandı (--no-caa)'
            }

        # 6. Web Güvenlik Başlıkları & HSTS Denetimi
        if starttls:
            na_msg = f'{starttls.upper()} protokolü için HTTP başlıkları uygulanamaz'
            cert_info['hsts'] = {
                'enabled': False,
                'check_status': CheckStatus.NOT_APPLICABLE,
                'status': na_msg
            }
            cert_info['security_headers'] = {
                'check_status': CheckStatus.NOT_APPLICABLE,
                'status': na_msg
            }
        elif check_hsts or check_headers:
            sec_headers = self._check_security_headers(
                hostname,
                port=port,
                verify=(is_trusted is True),
                sni=sni,
                check_all=check_headers,
                check_hsts=check_hsts
            )
            cert_info['security_headers'] = sec_headers
            cert_info['hsts'] = sec_headers.get(
                'hsts',
                {'enabled': False, 'check_status': CheckStatus.FAIL, 'status': 'Eksik'}
            )
        else:
            cert_info['hsts'] = {
                'enabled': False,
                'check_status': CheckStatus.SKIPPED,
                'status': 'HSTS kontrolü atlandı (--no-hsts)'
            }
            cert_info['security_headers'] = {
                'check_status': CheckStatus.SKIPPED,
                'status': 'Güvenlik başlıkları kontrolü atlandı'
            }

        # 7. Protokol ve El Sıkışma Matrisi (TLS 1.0, 1.1, 1.2, 1.3 ve Zayıf Cipher Testleri)
        if check_matrix:
            protocols_res = self._probe_protocol_matrix(hostname, port, starttls=starttls, sni=sni)
            if isinstance(protocols_res, dict) and 'check_status' not in protocols_res:
                any_supported = any(
                    protocols_res.get(v, {}).get('supported')
                    for v in ('TLSv1.0', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3')
                )
                has_legacy_tls = (
                    protocols_res.get('TLSv1.0', {}).get('supported')
                    or protocols_res.get('TLSv1.1', {}).get('supported')
                )
                if not any_supported:
                    protocols_res['check_status'] = CheckStatus.ERROR
                elif has_legacy_tls:
                    protocols_res['check_status'] = CheckStatus.FAIL
                else:
                    protocols_res['check_status'] = CheckStatus.PASS
            cert_info['protocols'] = protocols_res

            legacy_res = self._probe_legacy_ciphers(hostname, port, starttls=starttls, sni=sni)
            if isinstance(legacy_res, dict) and 'check_status' not in legacy_res:
                has_weak_legacy = bool(legacy_res.get('static_rsa_accepted') or legacy_res.get('cbc_accepted'))
                if has_weak_legacy:
                    legacy_res['check_status'] = CheckStatus.FAIL
                elif legacy_res.get('errors'):
                    legacy_res['check_status'] = CheckStatus.ERROR
                else:
                    legacy_res['check_status'] = CheckStatus.PASS
            cert_info['legacy_ciphers'] = legacy_res
        else:
            cert_info['protocols'] = {
                'status': 'SKIPPED',
                'check_status': CheckStatus.SKIPPED,
                'message': 'Protokol matrisi kontrolü atlandı (--no-matrix)'
            }
            cert_info['legacy_ciphers'] = {
                'status': 'SKIPPED',
                'check_status': CheckStatus.SKIPPED,
                'message': 'Zayıf şifreleme kontrolü atlandı (--no-matrix)'
            }

        # 8. Güvenlik Değerlendirmesi ve Skorlama (Grade Calculation)
        cert_info['security_evaluation'] = self._evaluate_security_detailed(cert_info)
        return cert_info, None

    def _extract_leaf_info(self, cert: x509.Certificate, cert_der: bytes) -> Dict[str, Any]:
        """Yaprak (Sunucu) sertifikasından ayrıntılı bilgileri çıkarır"""
        info: Dict[str, Any] = {}

        info['serial_number'] = format(cert.serial_number, 'x').upper()
        info['version'] = cert.version.name if hasattr(cert.version, 'name') else str(cert.version.value)
        info['fingerprint_sha256'] = cert.fingerprint(hashes.SHA256()).hex().upper()
        info['fingerprint_sha1'] = cert.fingerprint(hashes.SHA1()).hex().upper()
        info['signature_algorithm'] = cert.signature_algorithm_oid._name

        # Geçerlilik tarihleri
        now_utc = datetime.datetime.now(datetime.timezone.utc)
        not_before_dt = _get_utc_datetime(cert, 'not_valid_before_utc', 'not_valid_before')
        not_after_dt = _get_utc_datetime(cert, 'not_valid_after_utc', 'not_valid_after')
        info['not_before'] = not_before_dt.isoformat() if not_before_dt else None
        info['not_after'] = not_after_dt.isoformat() if not_after_dt else None
        info['days_remaining'] = (not_after_dt - now_utc).days if not_after_dt else 0
        info['is_expired'] = bool(not_after_dt and not_after_dt <= now_utc)
        info['is_not_yet_valid'] = bool(not_before_dt and not_before_dt > now_utc)
        info['is_expiring_soon'] = (not info['is_expired']) and (0 <= info['days_remaining'] <= 30)

        # Subject ve Issuer
        info['subject'] = self._get_name_attributes(cert.subject)
        info['issuer'] = self._get_name_attributes(cert.issuer)

        # Subject Alternative Names (SAN)
        info['san'] = self._get_san(cert)

        # Anahtar Bilgileri
        public_key = cert.public_key()
        info['public_key_type'] = public_key.__class__.__name__.replace('_', '').replace('PublicKey', '')
        info['public_key_size'] = getattr(public_key, 'key_size', 'N/A')

        # Key Usage & EKU
        try:
            ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
            info['key_usage'] = self._get_key_usage(ku)
        except Exception:
            info['key_usage'] = []

        try:
            eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
            info['extended_key_usage'] = [oid._name for oid in eku]
        except Exception:
            info['extended_key_usage'] = []

        return info

    def _extract_chain_info(self, chain_certs: List[x509.Certificate]) -> List[Dict[str, Any]]:
        """Sertifika güven zincirindeki her bir sertifikayı ayrıntılı analiz eder"""
        chain_info = []
        total = len(chain_certs)
        now_utc = datetime.datetime.now(datetime.timezone.utc)

        for idx, cert in enumerate(chain_certs):
            is_self_signed = (cert.subject == cert.issuer)
            is_ca = False
            path_len = None

            try:
                bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
                is_ca = bc.ca
                path_len = bc.path_length
            except Exception:
                pass

            if idx == 0:
                role = "Sunucu / Yaprak (Leaf)"
            elif idx == total - 1 and is_self_signed:
                role = "Kök Sertifika Otoritesi (Root CA)"
            else:
                role = "Ara Sertifika Otoritesi (Intermediate CA)"

            pub_key = cert.public_key()
            c_nb = _get_utc_datetime(cert, 'not_valid_before_utc', 'not_valid_before')
            c_na = _get_utc_datetime(cert, 'not_valid_after_utc', 'not_valid_after')
            days_left = (c_na - now_utc).days if c_na else 0

            chain_info.append({
                'index': idx,
                'role': role,
                'is_ca': is_ca,
                'path_length': path_len,
                'is_self_signed': is_self_signed,
                'subject': self._get_name_attributes(cert.subject),
                'issuer': self._get_name_attributes(cert.issuer),
                'serial_number': format(cert.serial_number, 'x').upper(),
                'signature_algorithm': cert.signature_algorithm_oid._name,
                'public_key_type': pub_key.__class__.__name__.replace('_', '').replace('PublicKey', ''),
                'public_key_size': getattr(pub_key, 'key_size', 'N/A'),
                'not_before': c_nb.isoformat() if c_nb else None,
                'not_after': c_na.isoformat() if c_na else None,
                'days_remaining': days_left,
                'is_expired': days_left < 0,
                'fingerprint_sha256': cert.fingerprint(hashes.SHA256()).hex().upper()
            })

        return chain_info

    @staticmethod
    def _verify_signature(
        public_key: Any,
        signature: bytes,
        data: bytes,
        signature_algorithm_oid: x509.ObjectIdentifier,
        signature_hash_algorithm: Optional[hashes.HashAlgorithm]
    ) -> bool:
        """Verilen açık anahtar ile imzanın kriptografik olarak geçerli olup olmadığını doğrular."""
        try:
            if isinstance(public_key, rsa.RSAPublicKey):
                if signature_hash_algorithm is None:
                    return False
                if signature_algorithm_oid == SignatureAlgorithmOID.RSASSA_PSS:
                    public_key.verify(
                        signature,
                        data,
                        padding.PSS(
                            mgf=padding.MGF1(signature_hash_algorithm),
                            salt_length=padding.PSS.AUTO
                        ),
                        signature_hash_algorithm
                    )
                else:
                    public_key.verify(
                        signature,
                        data,
                        padding.PKCS1v15(),
                        signature_hash_algorithm
                    )
                return True
            if isinstance(public_key, ec.EllipticCurvePublicKey):
                if signature_hash_algorithm is None:
                    return False
                public_key.verify(signature, data, ec.ECDSA(signature_hash_algorithm))
                return True
            if isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
                public_key.verify(signature, data)
                return True
            if isinstance(public_key, dsa.DSAPublicKey):
                if signature_hash_algorithm is None:
                    return False
                public_key.verify(signature, data, signature_hash_algorithm)
                return True
        except (InvalidSignature, Exception):
            return False
        return False

    def _verify_ocsp_response(
        self,
        ocsp_resp: ocsp.OCSPResponse,
        leaf_cert: x509.Certificate,
        issuer_cert: x509.Certificate,
        now: Optional[datetime.datetime] = None
    ) -> Tuple[bool, Optional[str], Optional[x509.Certificate]]:
        """
        OCSP yanıtını RFC 6960 kurallarına göre doğrular:
        1. Yanıt durumu (SUCCESSFUL)
        2. CertID eşleşmesi (serial_number, issuer_name_hash, issuer_key_hash)
        3. Yanıtlayıcı yetkisi (CA veya CA tarafından OCSPSigning EKU ile yetkilendirilmiş responder)
        4. Kriptografik imza doğrulaması
        5. Geçerlilik penceresi (thisUpdate / nextUpdate)
        """
        if ocsp_resp.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
            return False, f"OCSP Responder yanıt durumu: {ocsp_resp.response_status.name}", None

        check_time = _ensure_utc(now) or datetime.datetime.now(datetime.timezone.utc)

        # 1. CertID Doğrulaması
        if ocsp_resp.serial_number != leaf_cert.serial_number:
            return False, "OCSP yanıtındaki seri numarası sorgulanan sertifika ile eşleşmiyor", None

        resp_hash_alg = ocsp_resp.hash_algorithm
        if resp_hash_alg is None:
            return False, "OCSP yanıtında CertID özet algoritması bulunmuyor", None

        try:
            expected_req = ocsp.OCSPRequestBuilder().add_certificate(
                leaf_cert, issuer_cert, resp_hash_alg
            ).build()
        except Exception as e:
            return False, f"OCSP CertID karşılaştırması yapılamadı: {e}", None

        if (
            ocsp_resp.issuer_name_hash != expected_req.issuer_name_hash
            or ocsp_resp.issuer_key_hash != expected_req.issuer_key_hash
        ):
            return False, "OCSP yanıtındaki CertID (issuer hashes) sorgulanan sertifika ile eşleşmiyor", None

        # 2. Responder Kimliği ve Yetkilendirme (RFC 6960 §4.2.2.2)
        def _matches_responder_id(cert: x509.Certificate) -> bool:
            if ocsp_resp.responder_name is not None:
                return cert.subject == ocsp_resp.responder_name
            if ocsp_resp.responder_key_hash is not None:
                try:
                    ski_digest = x509.SubjectKeyIdentifier.from_public_key(cert.public_key()).digest
                    return ski_digest == ocsp_resp.responder_key_hash
                except Exception:
                    return False
            return False

        authorized_signers: List[x509.Certificate] = []
        seen_signer_fps = set()

        def _add_authorized_signer(cert: x509.Certificate) -> None:
            fp = cert.fingerprint(hashes.SHA256())
            if fp not in seen_signer_fps:
                seen_signer_fps.add(fp)
                authorized_signers.append(cert)

        if _matches_responder_id(issuer_cert):
            _add_authorized_signer(issuer_cert)

        embedded_certs = getattr(ocsp_resp, 'certificates', None) or []
        issuer_pub_bytes = issuer_cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo
        )
        for cand in embedded_certs:
            if not _matches_responder_id(cand):
                continue
            try:
                cand_pub_bytes = cand.public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo
                )
                if cand.subject == issuer_cert.subject and cand_pub_bytes == issuer_pub_bytes:
                    _add_authorized_signer(issuer_cert)
                    continue
            except Exception:
                pass

            # Yetkilendirilmiş (delegated) OCSP yanıtlayıcı doğrulaması
            if cand.issuer != issuer_cert.subject:
                continue
            try:
                cand.verify_directly_issued_by(issuer_cert)
            except Exception:
                continue

            cand_nb = _get_utc_datetime(cand, 'not_valid_before_utc', 'not_valid_before')
            cand_na = _get_utc_datetime(cand, 'not_valid_after_utc', 'not_valid_after')
            if cand_nb is None or cand_na is None or not (cand_nb <= check_time <= cand_na):
                continue

            try:
                eku = cand.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
                if ExtendedKeyUsageOID.OCSP_SIGNING not in eku:
                    continue
            except Exception:
                continue

            _add_authorized_signer(cand)

        if not authorized_signers:
            return False, "OCSP yanıtlayıcısı (Responder) bu CA tarafından yetkilendirilmemiş", None

        # 3. Kriptografik İmza Doğrulaması (anahtar değişimi / rollover durumları dahil)
        signer_cert: Optional[x509.Certificate] = None
        for cand_signer in authorized_signers:
            if self._verify_signature(
                cand_signer.public_key(),
                ocsp_resp.signature,
                ocsp_resp.tbs_response_bytes,
                ocsp_resp.signature_algorithm_oid,
                ocsp_resp.signature_hash_algorithm
            ):
                signer_cert = cand_signer
                break

        if signer_cert is None:
            return False, "OCSP yanıtının kriptografik imzası doğrulanamadı", None

        # 4. Geçerlilik Süresi (thisUpdate / nextUpdate)
        this_update = _get_utc_datetime(ocsp_resp, 'this_update_utc', 'this_update')
        next_update = _get_utc_datetime(ocsp_resp, 'next_update_utc', 'next_update')
        if this_update is None or this_update > check_time:
            return False, "OCSP yanıtı henüz geçerli değil (thisUpdate gelecekte veya eksik)", None

        if next_update is not None:
            if next_update < this_update:
                return False, "OCSP yanıtının geçerlilik aralığı tutarsız (nextUpdate < thisUpdate)", None
            if next_update <= check_time:
                return False, "OCSP yanıtının geçerlilik süresi dolmuş (nextUpdate geçmiş)", None
        else:
            if (check_time - this_update) > datetime.timedelta(hours=24):
                return False, "OCSP yanıtında nextUpdate bulunmuyor ve thisUpdate 24 saatten eski", None

        return True, None, signer_cert

    def _check_ocsp(
        self,
        leaf_cert: x509.Certificate,
        issuer_cert: Optional[x509.Certificate],
        now: Optional[datetime.datetime] = None
    ) -> Dict[str, Any]:
        """OCSP (Online Certificate Status Protocol) ile iptal durumunu kriptografik olarak doğrular"""
        # CRL Dağıtım Noktalarını Çek
        crl_urls: List[str] = []
        try:
            crl_ext = leaf_cert.extensions.get_extension_for_oid(ExtensionOID.CRL_DISTRIBUTION_POINTS).value
            for dp in crl_ext:
                if dp.full_name:
                    for fn in dp.full_name:
                        crl_urls.append(str(fn.value))
        except Exception:
            pass

        # AIA Uzantısından OCSP URL'lerini Bul
        ocsp_urls: List[str] = []
        try:
            aia = leaf_cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
            for desc in aia:
                if desc.access_method == x509.AuthorityInformationAccessOID.OCSP:
                    u = str(desc.access_location.value).strip()
                    if u and u not in ocsp_urls:
                        ocsp_urls.append(u)
        except Exception:
            pass

        if not ocsp_urls:
            return {
                'status': 'NO_OCSP_RESPONDER',
                'check_status': CheckStatus.NOT_APPLICABLE,
                'verified': False,
                'revocation_status': 'OCSP Yok (CRL Mevcut)' if crl_urls else 'Bilinmiyor',
                'message': 'Sertifikada OCSP Responder adresi bulunmuyor (Modern CA politikası gereği CRL kullanılmaktadır)',
                'responder_url': None,
                'crl_urls': crl_urls
            }

        if not issuer_cert:
            return {
                'status': 'UNKNOWN',
                'check_status': CheckStatus.ERROR,
                'verified': False,
                'reason': 'NO_ISSUER',
                'revocation_status': 'Doğrulanamadı (UNKNOWN)',
                'message': 'Ara sertifika (Issuer) zincirde yer almadığı için OCSP doğrulaması tamamlanamadı',
                'responder_url': ocsp_urls[0],
                'crl_urls': crl_urls
            }

        errors: List[Dict[str, str]] = []
        for responder_url in ocsp_urls:
            if not responder_url.startswith(('http://', 'https://')):
                errors.append({
                    'url': responder_url,
                    'error': f"Desteklenmeyen OCSP protokol şeması (Yalnızca HTTP/HTTPS izin verilir): {responder_url}"
                })
                continue

            try:
                builder = ocsp.OCSPRequestBuilder()
                # RFC 6960 uyarınca CA'lar çoğunlukla SHA-1 CertID kullanır
                builder = builder.add_certificate(leaf_cert, issuer_cert, hashes.SHA1())
                ocsp_req = builder.build()
                req_data = ocsp_req.public_bytes(serialization.Encoding.DER)

                http_req = urllib.request.Request(
                    responder_url,
                    data=req_data,
                    headers={
                        'Content-Type': 'application/ocsp-request',
                        'User-Agent': 'sslpy/2.0',
                        'Accept': 'application/ocsp-response'
                    }
                )

                handlers = []
                if self.proxy:
                    handlers.append(urllib.request.ProxyHandler({'http': self.proxy, 'https': self.proxy}))
                opener = urllib.request.build_opener(*handlers)

                # Max 1 MB OCSP yanıt sınırı (DoS/OOM koruması)
                with opener.open(http_req, timeout=self.timeout) as resp:
                    resp_data = resp.read(1024 * 1024 + 1)
                    if len(resp_data) > 1024 * 1024:
                        errors.append({'url': responder_url, 'error': 'OCSP yanıtı 1 MB sınırını aştı'})
                        continue

                ocsp_resp = ocsp.load_der_ocsp_response(resp_data)
                is_valid, verify_err, _ = self._verify_ocsp_response(
                    ocsp_resp, leaf_cert, issuer_cert, now=now
                )
                if not is_valid:
                    errors.append({'url': responder_url, 'error': verify_err or 'OCSP doğrulama hatası'})
                    continue

                this_upd = _get_utc_datetime(ocsp_resp, 'this_update_utc', 'this_update')
                next_upd = _get_utc_datetime(ocsp_resp, 'next_update_utc', 'next_update')
                cert_status = ocsp_resp.certificate_status
                if cert_status == ocsp.OCSPCertStatus.GOOD:
                    return {
                        'status': 'GOOD',
                        'check_status': CheckStatus.PASS,
                        'verified': True,
                        'revocation_status': 'GEÇERLİ (GOOD)',
                        'message': 'Sertifika iptal edilmemiş, aktif ve kriptografik olarak doğrulandı',
                        'responder_url': responder_url,
                        'this_update': this_upd.isoformat() if this_upd else None,
                        'next_update': next_upd.isoformat() if next_upd else None,
                        'crl_urls': crl_urls,
                        'errors': errors
                    }
                elif cert_status == ocsp.OCSPCertStatus.REVOKED:
                    rev_time = _get_utc_datetime(ocsp_resp, 'revocation_time_utc', 'revocation_time')
                    return {
                        'status': 'REVOKED',
                        'check_status': CheckStatus.FAIL,
                        'verified': True,
                        'revocation_status': 'İPTAL EDİLMİŞ (REVOKED!)',
                        'message': 'UYARI: Bu sertifika sertifika otoritesi (CA) tarafından İPTAL EDİLMİŞTİR!',
                        'responder_url': responder_url,
                        'revocation_time': rev_time.isoformat() if rev_time else None,
                        'revocation_reason': str(ocsp_resp.revocation_reason),
                        'crl_urls': crl_urls,
                        'errors': errors
                    }
                else:
                    return {
                        'status': 'UNKNOWN',
                        'check_status': CheckStatus.ERROR,
                        'verified': True,
                        'revocation_status': 'BİLİNMİYOR (UNKNOWN)',
                        'message': 'OCSP Responder sertifikanın iptal durumunu UNKNOWN olarak bildirdi',
                        'responder_url': responder_url,
                        'crl_urls': crl_urls,
                        'errors': errors
                    }
            except Exception as e:
                errors.append({'url': responder_url, 'error': str(e)})
                continue

        last_err = errors[-1]['error'] if errors else 'Bilinmeyen OCSP hatası'
        return {
            'status': 'ERROR',
            'check_status': CheckStatus.ERROR,
            'verified': False,
            'revocation_status': 'Doğrulama Başarısız',
            'message': f"OCSP yanıtı alınamadı veya doğrulanamadı: {last_err}",
            'responder_url': ocsp_urls[-1],
            'crl_urls': crl_urls,
            'errors': errors
        }

    def _check_crl(
        self,
        leaf_cert: x509.Certificate,
        issuer_cert: Optional[x509.Certificate] = None,
        chain_certs: Optional[List[x509.Certificate]] = None,
        now: Optional[datetime.datetime] = None
    ) -> Dict[str, Any]:
        """
        Sertifikadaki CRL Dağıtım Noktalarını (CRL Distribution Points) indirir;
        imza, düzenleyici (Issuer) kimliği ve geçerlilik penceresini kriptografik
        olarak doğruladıktan sonra seri numarasının iptal durumunu denetler.
        """
        crl_urls: List[str] = []
        try:
            crl_ext = leaf_cert.extensions.get_extension_for_oid(ExtensionOID.CRL_DISTRIBUTION_POINTS)
            for dp in crl_ext.value:
                if dp.full_name:
                    for name in dp.full_name:
                        if isinstance(name, x509.UniformResourceIdentifier):
                            u = str(name.value).strip()
                            if u.startswith(('http://', 'https://')) and u not in crl_urls:
                                crl_urls.append(u)
        except Exception:
            pass

        if not crl_urls:
            return {
                'status': 'NO_CRL_URL',
                'check_status': CheckStatus.NOT_APPLICABLE,
                'verified': False,
                'message': 'Sertifikada geçerli HTTP/HTTPS CRL dağıtım noktası (CRL Distribution Point) tanımlı değil',
                'urls': []
            }

        # Düzenleyici sertifikayı kriptografik imza doğrulaması ile belirle
        resolved_issuer = issuer_cert
        if resolved_issuer is None and chain_certs:
            resolved_issuer = self._find_verified_issuer(leaf_cert, chain_certs)
        if resolved_issuer is None and leaf_cert.subject == leaf_cert.issuer:
            try:
                leaf_cert.verify_directly_issued_by(leaf_cert)
                resolved_issuer = leaf_cert
            except Exception:
                resolved_issuer = None

        if resolved_issuer is None:
            return {
                'status': 'ERROR',
                'check_status': CheckStatus.ERROR,
                'verified': False,
                'message': 'Ara sertifika (Issuer) bulunamadığı için CRL imzası doğrulanamıyor',
                'urls': crl_urls
            }

        # Issuer sertifikasının CRL imzalama yetkisini kontrol et (KeyUsage varsa)
        try:
            ku = resolved_issuer.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
            if not ku.crl_sign:
                return {
                    'status': 'ERROR',
                    'check_status': CheckStatus.ERROR,
                    'verified': False,
                    'message': 'Düzenleyici sertifikanın CRL imzalama yetkisi (crlSign) bulunmuyor',
                    'urls': crl_urls
                }
        except x509.ExtensionNotFound:
            pass
        except Exception:
            pass

        issuer_ski: Optional[bytes] = None
        try:
            issuer_ski = resolved_issuer.extensions.get_extension_for_oid(
                ExtensionOID.SUBJECT_KEY_IDENTIFIER
            ).value.digest
        except Exception:
            pass

        check_time = _ensure_utc(now) or datetime.datetime.now(datetime.timezone.utc)
        target_serial = leaf_cert.serial_number
        errors: List[Dict[str, str]] = []
        max_crl_size = 30 * 1024 * 1024

        for checked_url in crl_urls:
            try:
                req = urllib.request.Request(
                    checked_url,
                    headers={'User-Agent': 'sslpy/2.0 (Certificate Revocation Checker)'}
                )
                handlers = []
                if self.proxy:
                    handlers.append(urllib.request.ProxyHandler({'http': self.proxy, 'https': self.proxy}))
                opener = urllib.request.build_opener(*handlers)

                with opener.open(req, timeout=self.timeout) as resp:
                    crl_data = resp.read(max_crl_size + 1)
                    if len(crl_data) > max_crl_size:
                        errors.append({
                            'url': checked_url,
                            'error': f"CRL listesi izin verilen maksimum boyutu aştı (> 30 MB): {checked_url}"
                        })
                        continue

                try:
                    crl = x509.load_der_x509_crl(crl_data, self.backend)
                except Exception:
                    crl = x509.load_pem_x509_crl(crl_data, self.backend)

                # 1. Düzenleyici (Issuer) kimliği ve AKI/SKI eşleşmesi
                if crl.issuer != resolved_issuer.subject or crl.issuer != leaf_cert.issuer:
                    errors.append({
                        'url': checked_url,
                        'error': 'CRL düzenleyici (Issuer) kimliği sertifikanın düzenleyicisi ile uyuşmuyor'
                    })
                    continue

                if issuer_ski is not None:
                    try:
                        aki = crl.extensions.get_extension_for_oid(
                            ExtensionOID.AUTHORITY_KEY_IDENTIFIER
                        ).value
                        if aki.key_identifier is not None and aki.key_identifier != issuer_ski:
                            errors.append({
                                'url': checked_url,
                                'error': 'CRL AuthorityKeyIdentifier değeri düzenleyici anahtarıyla uyuşmuyor'
                            })
                            continue
                    except x509.ExtensionNotFound:
                        pass
                    except Exception:
                        pass

                # 2. Kriptografik İmza Doğrulaması
                try:
                    sig_ok = crl.is_signature_valid(resolved_issuer.public_key())
                except Exception:
                    sig_ok = False
                if not sig_ok:
                    errors.append({
                        'url': checked_url,
                        'error': 'CRL imzası düzenleyici açık anahtarı ile doğrulanamadı'
                    })
                    continue

                # 3. CRL Geçerlilik Penceresi (lastUpdate / nextUpdate)
                last_update = _get_utc_datetime(crl, 'last_update_utc', 'last_update')
                next_update = _get_utc_datetime(crl, 'next_update_utc', 'next_update')
                if last_update is None or last_update > check_time:
                    errors.append({
                        'url': checked_url,
                        'error': 'CRL henüz geçerli değil (lastUpdate gelecekte veya eksik)'
                    })
                    continue

                if next_update is None or next_update <= check_time or next_update < last_update:
                    errors.append({
                        'url': checked_url,
                        'error': 'CRL geçerlilik süresi dolmuş veya nextUpdate eksik/hatalı'
                    })
                    continue

                # 4. İptal Kaydı Kontrolü
                revoked_cert = crl.get_revoked_certificate_by_serial_number(target_serial)
                if revoked_cert:
                    rev_dt = _get_utc_datetime(revoked_cert, 'revocation_date_utc', 'revocation_date')
                    rev_date = rev_dt.isoformat() if rev_dt else ''
                    return {
                        'status': 'REVOKED',
                        'check_status': CheckStatus.FAIL,
                        'verified': True,
                        'message': f"DİKKAT: Sertifika CRL listesinde İPTAL EDİLMİŞTİR! (İptal Tarihi: {rev_date})",
                        'url': checked_url,
                        'urls': crl_urls,
                        'revocation_date': rev_date,
                        'last_update': last_update.isoformat(),
                        'next_update': next_update.isoformat(),
                        'errors': errors
                    }
                else:
                    return {
                        'status': 'GOOD',
                        'check_status': CheckStatus.PASS,
                        'verified': True,
                        'message': f"Geçerli (CRL imzası ve geçerliliği doğrulandı, iptal kaydı yok; Sonraki Güncelleme: {next_update.isoformat()})",
                        'url': checked_url,
                        'urls': crl_urls,
                        'last_update': last_update.isoformat(),
                        'next_update': next_update.isoformat(),
                        'errors': errors
                    }
            except Exception as e:
                errors.append({'url': checked_url, 'error': str(e)})
                continue

        last_err = errors[-1]['error'] if errors else 'Bilinmeyen CRL hatası'
        return {
            'status': 'ERROR',
            'check_status': CheckStatus.ERROR,
            'verified': False,
            'message': f"CRL listesi indirilemedi veya doğrulanamadı ({last_err})",
            'url': crl_urls[-1],
            'urls': crl_urls,
            'errors': errors
        }

    @staticmethod
    def _hostname_matches_pattern(expected_host: str, pattern: str) -> bool:
        """Hedef alan adının sertifika DNS/CN deseniyle (RFC 6125 wildcard dahil) eşleşip eşleşmediğini kontrol eder."""
        host = expected_host.lower().strip().strip('[]').rstrip('.')
        pat = pattern.lower().strip().rstrip('.')
        if not host or not pat:
            return False
        if host == pat:
            return True
        if pat.startswith('*.'):
            try:
                ipaddress.ip_address(host)
                return False
            except ValueError:
                pass
            suffix = pat[1:]  # '.example.com'
            if host.endswith(suffix):
                prefix = host[:-len(suffix)]
                return bool(prefix) and '.' not in prefix
        return False

    @classmethod
    def _is_wildcard_cert_for_domain(cls, cert_info: Dict[str, Any], target_domain: str) -> bool:
        """Hedef alan adı için geçerli sertifikanın wildcard eşleşmesi kullanıp kullanmadığını belirler."""
        domain = target_domain.lower().strip().strip('[]').rstrip('.')
        if not domain:
            return False
        san_dns = [d.lower().strip().rstrip('.') for d in cert_info.get('san', {}).get('DNS', [])]
        candidates = san_dns
        if not candidates:
            cn = (cert_info.get('subject', {}).get('common_name') or '').lower().strip().rstrip('.')
            if cn:
                candidates = [cn]

        if domain in candidates:
            return False
        for entry in candidates:
            if entry.startswith('*.') and cls._hostname_matches_pattern(domain, entry):
                return True
        return False

    @staticmethod
    def _identify_issuer_ca(issuer_name: str, issuer_cn: Optional[str] = None) -> Optional[str]:
        """Düzenleyici CA adını yalnızca kesin/normalize edilmiş eşlemelerle kanonik CA kimliğine çevirir."""
        for candidate in (issuer_name, issuer_cn or ''):
            raw = candidate.strip().lower().rstrip('.')
            if not raw:
                continue
            if raw in CAA_DOMAIN_TO_CA:
                return CAA_DOMAIN_TO_CA[raw]
            norm = _normalize_ca_identifier(candidate)
            if norm in ISSUER_NAME_TO_CA:
                return ISSUER_NAME_TO_CA[norm]
        return None

    def _check_caa_records(
        self,
        domain: str,
        issuer_name: str,
        is_wildcard: bool = False,
        issuer_cn: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        RFC 6844 / RFC 8659 uyarınca domain ve üst domainler için DNS CAA kayıtlarını sorgular;
        issue ve issuewild semantiğini uygulayarak düzenleyici CA yetkilendirmesini güvenli biçimde doğrular.
        """
        if not HAS_DNSPYTHON:
            return {
                'supported': False,
                'check_status': CheckStatus.ERROR,
                'status': 'dnspython kütüphanesi yüklü değil (pip install dnspython)',
                'records': [],
                'matched': None
            }

        # IP adresi girilmişse CAA sorgusu yapılamaz
        clean_domain = domain.strip().strip('[]')
        try:
            ipaddress.ip_address(clean_domain)
            return {
                'supported': False,
                'check_status': CheckStatus.NOT_APPLICABLE,
                'status': 'IP adresi için DNS CAA sorgulanamaz',
                'records': [],
                'matched': None
            }
        except ValueError:
            pass

        parts = clean_domain.strip('.').split('.')
        found_records = []
        queried_domain = clean_domain
        dns_error: Optional[str] = None

        resolver = dns.resolver.Resolver()
        resolver.timeout = min(3, self.timeout)
        resolver.lifetime = min(3, self.timeout)

        # RFC 8659 tree climbing
        for i in range(len(parts) - 1):
            cur = '.'.join(parts[i:])
            answers = None
            try:
                answers = resolver.resolve(cur, 'CAA')
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                continue
            except (dns.resolver.LifetimeTimeout, dns.resolver.Timeout, dns.exception.DNSException) as primary_err:
                # Yerel/kurumsal DNS sunucusu CAA sorgularını engelliyor veya zaman aşımına uğruyorsa genel DNS'e başvur
                try:
                    fallback_resolver = dns.resolver.Resolver(configure=False)
                    fallback_resolver.nameservers = ['8.8.8.8', '1.1.1.1']
                    fallback_resolver.timeout = min(3, self.timeout)
                    fallback_resolver.lifetime = min(3, self.timeout)
                    answers = fallback_resolver.resolve(cur, 'CAA')
                except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                    continue
                except Exception as fb_err:
                    dns_error = str(fb_err) or str(primary_err)
                    break
            except Exception as err:
                dns_error = str(err)
                break

            if answers:
                for rdata in answers:
                    tag_str = rdata.tag.decode('ascii', errors='ignore') if isinstance(rdata.tag, bytes) else str(rdata.tag)
                    val_str = rdata.value.decode('utf-8', errors='ignore') if isinstance(rdata.value, bytes) else str(rdata.value)
                    found_records.append({
                        'flags': rdata.flags,
                        'tag': tag_str,
                        'value': val_str
                    })
                queried_domain = cur
                break  # İlk bulunan seviyede dur

        if not found_records:
            if dns_error is not None:
                return {
                    'supported': False,
                    'check_status': CheckStatus.ERROR,
                    'status': f'DNS CAA sorgusu başarısız oldu ({dns_error})',
                    'queried_domain': queried_domain,
                    'records': [],
                    'matched': None
                }
            return {
                'supported': False,
                'check_status': CheckStatus.NOT_APPLICABLE,
                'status': 'CAA kaydı bulunamadı (Herhangi bir CA sertifika üretebilir)',
                'queried_domain': queried_domain,
                'records': [],
                'matched': None
            }

        issue_records = [r for r in found_records if r.get('tag', '').lower() == 'issue']
        issuewild_records = [r for r in found_records if r.get('tag', '').lower() == 'issuewild']

        if is_wildcard:
            if issuewild_records:
                applicable_records = issuewild_records
                applicable_tag = 'issuewild'
            else:
                applicable_records = issue_records
                applicable_tag = 'issue'
        else:
            applicable_records = issue_records
            applicable_tag = 'issue'

        if not applicable_records:
            return {
                'supported': True,
                'check_status': CheckStatus.NOT_APPLICABLE,
                'queried_domain': queried_domain,
                'applicable_tag': applicable_tag,
                'is_wildcard': is_wildcard,
                'unknown_ca': False,
                'status': f"Aktif ({len(found_records)} kayıt) - Hedef sertifika türü için uygulanabilir '{applicable_tag}' CAA kaydı bulunmuyor",
                'records': found_records,
                'matched': None
            }

        caa_domains = [r['value'].split(';', 1)[0].strip().lower().rstrip('.') for r in applicable_records]
        non_empty_domains = [d for d in caa_domains if d]

        # Yalnızca ";" (tüm CA'ları engelle) kaydı varsa
        if not non_empty_domains:
            return {
                'supported': True,
                'check_status': CheckStatus.FAIL,
                'queried_domain': queried_domain,
                'applicable_tag': applicable_tag,
                'is_wildcard': is_wildcard,
                'unknown_ca': False,
                'status': f"Aktif ({len(found_records)} kayıt) - UYARI: '{applicable_tag}' CAA kaydı tüm CA'ları engelliyor (';')",
                'records': found_records,
                'matched': False
            }

        issuer_ca = self._identify_issuer_ca(issuer_name, issuer_cn)
        raw_issuer_candidates = {
            cand.strip().lower().rstrip('.')
            for cand in (issuer_name, issuer_cn or '')
            if cand and cand.strip()
        }
        known_caa_cas = {CAA_DOMAIN_TO_CA[d] for d in non_empty_domains if d in CAA_DOMAIN_TO_CA}
        unknown_caa_domains = [d for d in non_empty_domains if d not in CAA_DOMAIN_TO_CA]

        if (issuer_ca is not None and issuer_ca in known_caa_cas) or any(
            d in raw_issuer_candidates for d in non_empty_domains
        ):
            return {
                'supported': True,
                'check_status': CheckStatus.PASS,
                'queried_domain': queried_domain,
                'applicable_tag': applicable_tag,
                'is_wildcard': is_wildcard,
                'unknown_ca': False,
                'status': f"Aktif ({len(found_records)} kayıt, {applicable_tag}) - Düzenleyici CA ({issuer_name}) onaylı",
                'records': found_records,
                'matched': True
            }

        if issuer_ca is not None and not unknown_caa_domains:
            return {
                'supported': True,
                'check_status': CheckStatus.FAIL,
                'queried_domain': queried_domain,
                'applicable_tag': applicable_tag,
                'is_wildcard': is_wildcard,
                'unknown_ca': False,
                'status': f"Aktif ({len(found_records)} kayıt, {applicable_tag}) - UYARI: Düzenleyici CA ({issuer_name}) CAA kaydında yetkilendirilmemiş",
                'records': found_records,
                'matched': False
            }

        unknown_ids = unknown_caa_domains if unknown_caa_domains else [issuer_name or issuer_cn or 'Bilinmeyen CA']
        return {
            'supported': True,
            'check_status': CheckStatus.ERROR,
            'queried_domain': queried_domain,
            'applicable_tag': applicable_tag,
            'is_wildcard': is_wildcard,
            'unknown_ca': True,
            'unknown_identifiers': unknown_ids,
            'status': f"Aktif ({len(found_records)} kayıt, {applicable_tag}) - Bilinmeyen CA tanımlayıcısı nedeniyle kesin eşleşme doğrulanamadı ({', '.join(unknown_ids)})",
            'records': found_records,
            'matched': None
        }

    def _parse_hsts_header(self, header_value: str) -> Dict[str, Any]:
        """Strict-Transport-Security başlığını RFC 6797 kurallarına göre ayrıştırır ve doğrular."""
        raw = (header_value or '').strip()
        subdomains = False
        preload = False
        seen_subdomains = False
        seen_preload = False
        max_age_count = 0
        max_age_val: Optional[int] = None
        malformed = False
        token_re = re.compile(r"^[!#$%&'*+\-.^_`|~0-9a-z]+$")

        if not raw:
            malformed = True
        else:
            parts = raw.split(';')
            for idx, part in enumerate(parts):
                token = part.strip()
                if not token:
                    # Yalnızca sondaki boş noktalı virgül toleranslıdır
                    if idx != len(parts) - 1:
                        malformed = True
                    continue

                if '=' in token:
                    name, val = token.split('=', 1)
                    d_name = name.strip().lower()
                    d_val = val.strip()
                    if not token_re.fullmatch(d_name):
                        malformed = True
                        continue
                    if len(d_val) >= 2 and d_val[0] == '"' and d_val[-1] == '"':
                        d_val = d_val[1:-1].strip()
                    if d_name == 'max-age':
                        max_age_count += 1
                        if max_age_count > 1 or not re.fullmatch(r'\d+', d_val):
                            malformed = True
                        else:
                            max_age_val = int(d_val)
                    elif d_name in ('includesubdomains', 'preload'):
                        malformed = True
                else:
                    d_name = token.lower()
                    if not token_re.fullmatch(d_name):
                        malformed = True
                    elif d_name == 'includesubdomains':
                        if seen_subdomains:
                            malformed = True
                        seen_subdomains = True
                        subdomains = True
                    elif d_name == 'preload':
                        if seen_preload:
                            malformed = True
                        seen_preload = True
                        preload = True
                    elif d_name == 'max-age':
                        malformed = True

        if malformed or max_age_count != 1 or max_age_val is None:
            return {
                'enabled': False,
                'valid': False,
                'malformed': True,
                'disabled_by_zero': False,
                'header': header_value,
                'max_age': None,
                'max_age_days': None,
                'include_subdomains': subdomains,
                'preload': preload,
                'check_status': CheckStatus.FAIL,
                'status': 'Geçersiz / Hatalı Biçimli HSTS Başlığı'
            }

        if max_age_val == 0:
            return {
                'enabled': False,
                'valid': True,
                'malformed': False,
                'disabled_by_zero': True,
                'header': header_value,
                'max_age': 0,
                'max_age_days': 0.0,
                'include_subdomains': subdomains,
                'preload': preload,
                'check_status': CheckStatus.FAIL,
                'status': 'Devre Dışı (max-age=0)'
            }

        days = round(max_age_val / 86400, 1)
        return {
            'enabled': True,
            'valid': True,
            'malformed': False,
            'disabled_by_zero': False,
            'header': header_value,
            'max_age': max_age_val,
            'max_age_days': days,
            'include_subdomains': subdomains,
            'preload': preload,
            'check_status': CheckStatus.PASS,
            'status': 'Aktif ve Güvenli' if max_age_val >= 15768000 else 'Aktif (Kısa Süreli max-age)'
        }

    def _check_security_headers(
        self,
        hostname: str,
        port: int = 443,
        verify: bool = True,
        sni: Optional[str] = None,
        check_all: bool = False,
        check_hsts: bool = True
    ) -> Dict[str, Any]:
        """
        HTTPS web sunucusundan güvenlik başlıklarını (HSTS, CSP, X-Frame-Options,
        X-Content-Type-Options, Referrer-Policy, Permissions-Policy) hedef ana bilgisayara
        doğrudan bağlanıp özel SNI ve Host başlığı göndererek çeker ve analiz eder.
        """
        clean_connect = hostname.strip().replace("\r", "").replace("\n", "")
        host_source = _normalize_host_ascii(sni) if sni else _normalize_host_ascii(clean_connect)
        server_name = host_source.strip("[]")
        formatted_host = f"[{host_source}]" if (":" in host_source and not host_source.startswith("[")) else host_source
        host_header = f"{formatted_host}:{port}" if port != 443 else formatted_host

        headers_result: Dict[str, Any] = {
            'target_host': hostname,
            'sni': server_name,
            'host_header': host_header,
            'hsts': (
                {'enabled': False, 'check_status': CheckStatus.FAIL, 'status': 'Eksik'}
                if check_hsts
                else {'enabled': False, 'check_status': CheckStatus.SKIPPED, 'status': 'HSTS kontrolü atlandı (--no-hsts)'}
            ),
            'csp': {'enabled': False, 'check_status': CheckStatus.FAIL, 'status': 'Eksik'},
            'x_frame_options': {'enabled': False, 'check_status': CheckStatus.FAIL, 'status': 'Eksik'},
            'x_content_type_options': {'enabled': False, 'check_status': CheckStatus.FAIL, 'status': 'Eksik'},
            'referrer_policy': {'enabled': False, 'check_status': CheckStatus.FAIL, 'status': 'Eksik'},
            'permissions_policy': {'enabled': False, 'check_status': CheckStatus.FAIL, 'status': 'Eksik'},
            'raw_headers': {}
        }

        try:
            if verify:
                ctx = self._build_verified_ssl_context()
            else:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE

            resp_headers: Dict[str, str] = {}
            with self._create_connected_socket(hostname, port, timeout=self.timeout) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=server_name) as ssock:
                    http_req = (
                        f"HEAD / HTTP/1.1\r\n"
                        f"Host: {host_header}\r\n"
                        f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) sslpy/2.0\r\n"
                        f"Accept: */*\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("latin1")
                    ssock.sendall(http_req)
                    http_resp = http.client.HTTPResponse(ssock, method="HEAD")
                    http_resp.begin()
                    headers_result['http_status'] = http_resp.status
                    for k, v in http_resp.headers.items():
                        resp_headers.setdefault(k.lower(), v)
                    http_resp.close()

            if check_all:
                headers_result['raw_headers'] = resp_headers

            # 1. HSTS
            if check_hsts and 'strict-transport-security' in resp_headers:
                headers_result['hsts'] = self._parse_hsts_header(resp_headers['strict-transport-security'])

            # 2. CSP (Content-Security-Policy)
            if 'content-security-policy' in resp_headers:
                csp_val = resp_headers['content-security-policy']
                headers_result['csp'] = {
                    'enabled': True,
                    'check_status': CheckStatus.PASS,
                    'header': csp_val,
                    'status': 'Aktif (XSS ve Enjeksiyon Koruması)'
                }

            # 3. X-Frame-Options (Clickjacking)
            if 'x-frame-options' in resp_headers:
                xfo_val = resp_headers['x-frame-options'].upper().strip()
                headers_result['x_frame_options'] = {
                    'enabled': True,
                    'check_status': CheckStatus.PASS,
                    'header': xfo_val,
                    'status': f'Aktif ({xfo_val} - Clickjacking Koruması)'
                }

            # 4. X-Content-Type-Options (MIME Sniffing)
            if 'x-content-type-options' in resp_headers:
                xcto_val = resp_headers['x-content-type-options'].lower().strip()
                headers_result['x_content_type_options'] = {
                    'enabled': True,
                    'check_status': CheckStatus.PASS,
                    'header': xcto_val,
                    'status': 'Aktif (nosniff - MIME Sniffing Korumalı)' if xcto_val == 'nosniff' else f'Aktif ({xcto_val})'
                }

            # 5. Referrer-Policy
            if 'referrer-policy' in resp_headers:
                ref_val = resp_headers['referrer-policy'].strip()
                headers_result['referrer_policy'] = {
                    'enabled': True,
                    'check_status': CheckStatus.PASS,
                    'header': ref_val,
                    'status': f'Aktif ({ref_val})'
                }

            # 6. Permissions-Policy / Feature-Policy
            if 'permissions-policy' in resp_headers or 'feature-policy' in resp_headers:
                perm_val = resp_headers.get('permissions-policy') or resp_headers.get('feature-policy')
                headers_result['permissions_policy'] = {
                    'enabled': True,
                    'check_status': CheckStatus.PASS,
                    'header': perm_val,
                    'status': 'Aktif (Donanım/API Kısıtlamaları)'
                }

            core_ok = (
                headers_result['csp'].get('enabled')
                and headers_result['x_frame_options'].get('enabled')
                and headers_result['x_content_type_options'].get('enabled')
                and (not check_hsts or headers_result['hsts'].get('check_status') == CheckStatus.PASS)
            )
            headers_result['check_status'] = CheckStatus.PASS if core_ok else CheckStatus.FAIL
            return headers_result
        except Exception as e:
            err_hsts = (
                {'enabled': False, 'check_status': CheckStatus.ERROR, 'status': f'Alınamadı ({str(e)})'}
                if check_hsts
                else {'enabled': False, 'check_status': CheckStatus.SKIPPED, 'status': 'HSTS kontrolü atlandı (--no-hsts)'}
            )
            return {
                'target_host': hostname,
                'sni': server_name,
                'host_header': host_header,
                'check_status': CheckStatus.ERROR,
                'hsts': err_hsts,
                'csp': {'enabled': False, 'check_status': CheckStatus.ERROR, 'status': 'Alınamadı'},
                'x_frame_options': {'enabled': False, 'check_status': CheckStatus.ERROR, 'status': 'Alınamadı'},
                'x_content_type_options': {'enabled': False, 'check_status': CheckStatus.ERROR, 'status': 'Alınamadı'},
                'referrer_policy': {'enabled': False, 'check_status': CheckStatus.ERROR, 'status': 'Alınamadı'},
                'permissions_policy': {'enabled': False, 'check_status': CheckStatus.ERROR, 'status': 'Alınamadı'},
                'error': str(e)
            }

    def _check_hsts(self, hostname: str, port: int = 443, verify: bool = True) -> Dict[str, Any]:
        """Geriye dönük uyumluluk için HTTP Strict Transport Security (HSTS) başlığını denetler"""
        res = self._check_security_headers(hostname, port, verify=verify)
        return res.get('hsts', {'enabled': False, 'header': None, 'status': 'Eksik'})

    def _check_certificate_transparency(self, cert: x509.Certificate) -> Dict[str, Any]:
        """Sertifika Şeffaflığı (Certificate Transparency - SCT) kayıtlarını denetler"""
        sct_oid = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2")
        try:
            ext = cert.extensions.get_extension_for_oid(sct_oid)
            scts = []
            for sct in ext.value:
                scts.append({
                    'version': str(sct.version.name) if hasattr(sct.version, 'name') else str(sct.version),
                    'log_id': sct.log_id.hex(),
                    'timestamp': sct.timestamp.isoformat() if hasattr(sct.timestamp, 'isoformat') else str(sct.timestamp)
                })
            return {
                'supported': True,
                'check_status': CheckStatus.PASS,
                'count': len(scts),
                'scts': scts,
                'status': f"Aktif ({len(scts)} adet gömülü SCT log kaydı)"
            }
        except Exception:
            return {
                'supported': False,
                'check_status': CheckStatus.FAIL,
                'count': 0,
                'scts': [],
                'status': 'Gömülü SCT kaydı bulunamadı'
            }

    def _probe_protocol_matrix(
        self,
        hostname: str,
        port: int,
        starttls: Optional[str] = None,
        sni: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Sunucunun desteklediği SSL/TLS sürümlerini (TLS 1.0, 1.1, 1.2, 1.3)
        bağımsız el sıkışmalarla paralel olarak test eder.
        """
        versions_to_test = [
            ('TLSv1.0', ssl.TLSVersion.TLSv1),
            ('TLSv1.1', ssl.TLSVersion.TLSv1_1),
            ('TLSv1.2', ssl.TLSVersion.TLSv1_2),
            ('TLSv1.3', ssl.TLSVersion.TLSv1_3),
        ]

        matrix_results = {}
        probe_timeout = min(3, self.timeout)
        server_name = _normalize_host_ascii(sni) if sni else _normalize_host_ascii(hostname)

        def _test_version(ver_name: str, ver_enum: ssl.TLSVersion):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers('ALL:@SECLEVEL=0')
            except Exception:
                pass
            try:
                ctx.minimum_version = ver_enum
                ctx.maximum_version = ver_enum
            except Exception as e:
                return ver_name, {
                    'supported': False,
                    'client_supported': False,
                    'cipher': None,
                    'reason': f"İstemci ortamında bu protokol desteklenmiyor ({e})"
                }

            try:
                with self._create_connected_socket(hostname, port, timeout=probe_timeout, starttls=starttls) as sock:
                    with ctx.wrap_socket(sock, server_hostname=server_name) as ssock:
                        c_info = ssock.cipher()
                        return ver_name, {
                            'supported': True,
                            'client_supported': True,
                            'version_negotiated': ssock.version(),
                            'cipher': c_info[0] if c_info else None,
                            'bits': c_info[2] if c_info else None,
                            'reason': 'Sunucu tarafından kabul edildi'
                        }
            except ssl.SSLError as e:
                reason_str = getattr(e, 'verify_message', None) or getattr(e, 'reason', None) or str(e)
                return ver_name, {
                    'supported': False,
                    'client_supported': True,
                    'cipher': None,
                    'reason': f"Reddedildi ({reason_str})"
                }
            except ConnectionResetError as e:
                return ver_name, {
                    'supported': False,
                    'client_supported': True,
                    'cipher': None,
                    'reason': f"Bağlantı sıfırlandı ({type(e).__name__})"
                }
            except (socket.timeout, ConnectionRefusedError, OSError) as e:
                return ver_name, {
                    'supported': False,
                    'client_supported': True,
                    'network_error': True,
                    'cipher': None,
                    'reason': f"Bağlantı hatası ({type(e).__name__}: {e})"
                }
            except Exception as e:
                return ver_name, {
                    'supported': False,
                    'client_supported': True,
                    'network_error': True,
                    'cipher': None,
                    'reason': str(e)
                }

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            future_to_ver = {
                executor.submit(_test_version, name, ver): name
                for name, ver in versions_to_test
            }
            for future in concurrent.futures.as_completed(future_to_ver):
                name, res = future.result()
                matrix_results[name] = res

        ordered_results = {}
        for name, _ in versions_to_test:
            if name in matrix_results:
                ordered_results[name] = matrix_results[name]
        return ordered_results

    def _probe_legacy_ciphers(
        self,
        hostname: str,
        port: int,
        starttls: Optional[str] = None,
        sni: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Sunucunun PFS desteği olmayan statik RSA (kRSA) veya CBC modu
        şifreleme kümelerini kabul edip etmediğini test eder.
        """
        results: Dict[str, Any] = {
            'static_rsa_accepted': False,
            'static_rsa_cipher': None,
            'cbc_accepted': False,
            'cbc_cipher': None,
            'details': [],
            'errors': []
        }
        probe_timeout = min(3, self.timeout)
        server_name = _normalize_host_ascii(sni) if sni else _normalize_host_ascii(hostname)

        # 1. Statik RSA Testi (Forward Secrecy Olmayan)
        ctx_rsa = ssl.create_default_context()
        ctx_rsa.check_hostname = False
        ctx_rsa.verify_mode = ssl.CERT_NONE
        try:
            ctx_rsa.set_ciphers('kRSA:@SECLEVEL=0')
            ctx_rsa.maximum_version = ssl.TLSVersion.TLSv1_2
            with self._create_connected_socket(hostname, port, timeout=probe_timeout, starttls=starttls) as sock:
                with ctx_rsa.wrap_socket(sock, server_hostname=server_name) as ssock:
                    c = ssock.cipher()
                    results['static_rsa_accepted'] = True
                    results['static_rsa_cipher'] = c[0] if c else None
                    results['details'].append(f"Statik RSA (kRSA) kabul ediliyor: {c[0] if c else 'N/A'}")
        except (ssl.SSLError, ConnectionResetError):
            results['static_rsa_accepted'] = False
        except (socket.timeout, ConnectionRefusedError, OSError) as e:
            results['static_rsa_accepted'] = False
            results['errors'].append(f"Statik RSA testi bağlantı hatası: {e}")
        except Exception as e:
            results['static_rsa_accepted'] = False
            results['errors'].append(f"Statik RSA testi hatası: {e}")

        # 2. CBC Modu Şifreleme Testi
        ctx_cbc = ssl.create_default_context()
        ctx_cbc.check_hostname = False
        ctx_cbc.verify_mode = ssl.CERT_NONE
        try:
            ctx_cbc.set_ciphers('AES-CBC:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-SHA:AES256-SHA:@SECLEVEL=0')
            ctx_cbc.maximum_version = ssl.TLSVersion.TLSv1_2
            with self._create_connected_socket(hostname, port, timeout=probe_timeout, starttls=starttls) as sock:
                with ctx_cbc.wrap_socket(sock, server_hostname=server_name) as ssock:
                    c = ssock.cipher()
                    c_name = c[0] if c else ''
                    if 'CBC' in c_name or ('SHA' in c_name and 'GCM' not in c_name and 'POLY1305' not in c_name):
                        results['cbc_accepted'] = True
                        results['cbc_cipher'] = c_name
                        results['details'].append(f"CBC modu şifreleme kabul ediliyor: {c_name}")
        except (ssl.SSLError, ConnectionResetError):
            results['cbc_accepted'] = False
        except (socket.timeout, ConnectionRefusedError, OSError) as e:
            results['cbc_accepted'] = False
            results['errors'].append(f"CBC testi bağlantı hatası: {e}")
        except Exception as e:
            results['cbc_accepted'] = False
            results['errors'].append(f"CBC testi hatası: {e}")

        return results

    def _analyze_cipher(self, cipher_name: str, ssl_version: str, bits: int) -> Dict[str, Any]:
        """
        Mevcut bağlantıda anlaşma sağlanan Cipher Suite'i kriptografik olarak ayrıştırır.
        """
        name = cipher_name or "N/A"
        name_upper = name.upper()
        is_tls13 = (ssl_version == "TLSv1.3") or name_upper.startswith("TLS_")

        # 1. Anahtar Değişimi (Key Exchange) ve PFS
        if is_tls13:
            key_exchange = "ECDHE / DHE (TLS 1.3 Ephemeral)"
            has_pfs = True
        elif "ECDHE" in name_upper:
            key_exchange = "ECDHE (Elliptic Curve Diffie-Hellman Ephemeral)"
            has_pfs = True
        elif "DHE" in name_upper or "EDH" in name_upper:
            key_exchange = "DHE (Diffie-Hellman Ephemeral)"
            has_pfs = True
        elif name_upper.startswith("AES") or name_upper.startswith("DES") or name_upper.startswith("RC4") or "RSA" in name_upper:
            key_exchange = "Statik RSA (Forward Secrecy Yok!)"
            has_pfs = False
        else:
            key_exchange = "Bilinmiyor"
            has_pfs = False

        # 2. Simetrik Şifreleme Algoritması (Bulk Encryption)
        if "AES_256_GCM" in name_upper or "AES256-GCM" in name_upper:
            encryption = "AES-GCM (256-bit)"
        elif "AES_128_GCM" in name_upper or "AES128-GCM" in name_upper:
            encryption = "AES-GCM (128-bit)"
        elif "CHACHA20" in name_upper:
            encryption = "ChaCha20-Poly1305 (256-bit)"
        elif "AES256-SHA" in name_upper or "AES256-CBC" in name_upper:
            encryption = "AES-CBC (256-bit)"
        elif "AES128-SHA" in name_upper or "AES128-CBC" in name_upper:
            encryption = "AES-CBC (128-bit)"
        elif "3DES" in name_upper or "DES-CBC3" in name_upper:
            encryption = "3DES (Triple DES - Zayıf)"
        elif "RC4" in name_upper:
            encryption = "RC4 (Kırılmış / Güvensiz)"
        else:
            encryption = name

        # 3. Mesaj Doğrulama (MAC / Integrity)
        if "GCM" in name_upper or "POLY1305" in name_upper or is_tls13:
            mac = "AEAD (Authenticated Encryption)"
        elif "SHA384" in name_upper:
            mac = "HMAC-SHA384"
        elif "SHA256" in name_upper:
            mac = "HMAC-SHA256"
        elif "SHA" in name_upper:
            mac = "HMAC-SHA1 (Eski)"
        elif "MD5" in name_upper:
            mac = "HMAC-MD5 (Güvensiz)"
        else:
            mac = "N/A"

        is_weak = any(w in name_upper for w in ["RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "ANON"])

        return {
            'name': name,
            'protocol': ssl_version,
            'bits': bits,
            'has_pfs': has_pfs,
            'key_exchange': key_exchange,
            'encryption': encryption,
            'mac': mac,
            'is_weak': is_weak,
            'pfs_status': "Aktif (Perfect Forward Secrecy)" if has_pfs else "Pasif (Forward Secrecy Yok!)"
        }

    @staticmethod
    def _calculate_grade(
        score: int,
        cert_info: Dict[str, Any],
        check_statuses: Dict[str, str],
        has_tls10: bool,
        has_tls11: bool,
        has_tls13: bool,
        has_pfs: bool,
        san_matched: bool = True
    ) -> Tuple[str, Optional[str], List[str]]:
        """
        Skor, güvenlik kısıtları ve tarama kapsamına göre harf notunu hesaplar.
        Atlanan veya hatalı kritik denetimler varsa A+ notu verilmez ve gerekçesi raporlanır.
        """
        grade_order = ['F', 'C', 'B', 'A', 'A+']

        if score >= 95:
            base_grade = 'A+'
        elif score >= 85:
            base_grade = 'A'
        elif score >= 70:
            base_grade = 'B'
        elif score >= 50:
            base_grade = 'C'
        else:
            base_grade = 'F'

        cap_reasons: List[str] = []
        cap_idx = grade_order.index('A+')

        def _apply_cap(target_grade: str, reason: str) -> None:
            nonlocal cap_idx
            idx = grade_order.index(target_grade)
            if idx < cap_idx:
                cap_idx = idx
            cap_reasons.append(reason)

        is_expired = bool(cert_info.get('is_expired', False))
        is_not_yet_valid = bool(cert_info.get('is_not_yet_valid', False))
        is_untrusted = (cert_info.get('trust', {}).get('is_trusted') is False)
        ocsp_info = cert_info.get('ocsp', {})
        crl_info = cert_info.get('crl', {})
        is_revoked = (ocsp_info.get('status') == 'REVOKED' or crl_info.get('status') == 'REVOKED')
        ssl_ver = cert_info.get('ssl_version', '') or ''
        cipher_details = cert_info.get('cipher_details', {}) or {}
        legacy = cert_info.get('legacy_ciphers', {}) or {}
        hsts = cert_info.get('hsts', {}) or {}

        if is_expired:
            _apply_cap('F', 'Sertifika süresi dolmuş')
        if is_not_yet_valid:
            _apply_cap('F', 'Sertifika henüz geçerli değil (notBefore gelecekte)')
        if is_untrusted:
            _apply_cap('F', 'Sertifika güven zinciri doğrulanamadı')
        if is_revoked:
            _apply_cap('F', 'Sertifika iptal edilmiş (REVOKED)')
        if not san_matched:
            _apply_cap('F', 'Hedef alan adı/IP sertifika SAN/CN bilgileriyle eşleşmiyor')
        if '1.0' in ssl_ver or '1.1' in ssl_ver:
            _apply_cap('F', f'Aktif bağlantı eski TLS sürümü ({ssl_ver}) ile kuruldu')
        if cipher_details.get('is_weak'):
            _apply_cap('F', f"Zayıf şifreleme kümesi kullanılıyor ({cipher_details.get('name')})")

        if has_tls10:
            _apply_cap('C', 'Sunucu güvensiz TLS 1.0 destekliyor')

        if check_statuses.get('trust') == CheckStatus.SKIPPED:
            _apply_cap('B', 'Sertifika güven doğrulaması atlandı (--no-verify)')
        if has_tls11:
            _apply_cap('B', 'Sunucu kullanımdan kaldırılmış TLS 1.1 destekliyor')
        if not has_pfs:
            _apply_cap('B', 'Perfect Forward Secrecy (PFS) aktif değil')

        proto_cs = check_statuses.get('protocols')
        legacy_cs = check_statuses.get('legacy_ciphers')
        if proto_cs in (CheckStatus.SKIPPED, CheckStatus.ERROR):
            _apply_cap('A', 'Protokol matrisi denetimi tamamlanmadı (atlandı veya hata)')
        elif not has_tls13:
            _apply_cap('A', 'Modern TLS 1.3 desteği tespit edilmedi')

        if legacy_cs in (CheckStatus.SKIPPED, CheckStatus.ERROR):
            _apply_cap('A', 'Zayıf/eski şifreleme denetimi tamamlanmadı (atlandı veya hata)')
        elif isinstance(legacy, dict) and legacy.get('static_rsa_accepted'):
            _apply_cap('A', 'Statik RSA (kRSA) şifreleme kümeleri kabul ediliyor')

        hsts_cs = check_statuses.get('hsts')
        if hsts_cs != CheckStatus.NOT_APPLICABLE:
            if hsts_cs != CheckStatus.PASS:
                _apply_cap('A', 'HSTS etkin değil, atlandı veya doğrulanamadı')
            elif (hsts.get('max_age') or 0) < 15768000:
                _apply_cap('A', 'HSTS max-age süresi 6 aydan kısa')

        ocsp_cs = check_statuses.get('ocsp')
        crl_cs = check_statuses.get('crl')
        if ocsp_cs == CheckStatus.ERROR or crl_cs == CheckStatus.ERROR:
            _apply_cap('A', 'İptal denetimi (OCSP/CRL) doğrulama hatasıyla sonuçlandı')
        elif (
            ocsp_cs in (CheckStatus.SKIPPED, CheckStatus.NOT_APPLICABLE)
            and crl_cs in (CheckStatus.SKIPPED, CheckStatus.NOT_APPLICABLE)
            and (ocsp_cs == CheckStatus.SKIPPED or crl_cs == CheckStatus.SKIPPED)
        ):
            _apply_cap('A', 'İptal denetimleri (OCSP/CRL) atlandı')

        final_idx = min(grade_order.index(base_grade), cap_idx)
        final_grade = grade_order[final_idx]
        grade_cap = grade_order[cap_idx] if cap_idx < grade_order.index('A+') else None
        return final_grade, grade_cap, cap_reasons

    def _evaluate_security_detailed(self, cert_info: Dict[str, Any]) -> Dict[str, Any]:
        """Kapsamlı güvenlik puanı (0-100), şeffaf kapsam bilgisi, harf notu ve bulguları hesaplar."""
        score = 100
        findings: List[Dict[str, str]] = []

        # 1. Güven & Sertifika Doğrulama
        trust = cert_info.get('trust', {}) or {}
        if trust.get('is_trusted') is False:
            score -= 50
            trust_cs = CheckStatus.FAIL
            findings.append({
                'level': 'CRITICAL',
                'message': f"Sertifika güven doğrulaması başarısız: {trust.get('error', 'Geçersiz Kök CA')}"
            })
        elif trust.get('is_trusted') is None:
            trust_cs = CheckStatus.SKIPPED
            findings.append({
                'level': 'WARNING',
                'message': "Sertifika doğrulaması kullanıcı tarafından atlandı (--no-verify)"
            })
        else:
            trust_cs = CheckStatus.PASS

        # 2. Geçerlilik Süresi
        days_left = cert_info.get('days_remaining', 0)
        if cert_info.get('is_not_yet_valid'):
            score -= 50
            findings.append({
                'level': 'CRITICAL',
                'message': f"Sertifika henüz geçerlilik başlangıç tarihine ulaşmamış (Not Yet Valid: {cert_info.get('not_before')})!"
            })
        if cert_info.get('is_expired'):
            score -= 50
            findings.append({
                'level': 'CRITICAL',
                'message': f"Sertifikanın süresi dolmuş! (Gecikme: {abs(days_left)} gün)"
            })
        elif cert_info.get('is_expiring_soon'):
            if days_left <= 7:
                score -= 20
                findings.append({
                    'level': 'CRITICAL',
                    'message': f"Sertifika süresinin dolmasına 7 günden az kaldı! ({days_left} gün)"
                })
            else:
                score -= 10
                findings.append({
                    'level': 'WARNING',
                    'message': f"Sertifika süresi yakında dolacak ({days_left} gün kaldı), yenileme başlatılmalı"
                })

        # 3. OCSP İptal Durumu
        ocsp_info = cert_info.get('ocsp', {}) or {}
        ocsp_st = ocsp_info.get('status')
        if ocsp_st == 'REVOKED':
            score = 0
            ocsp_cs = CheckStatus.FAIL
            findings.append({
                'level': 'CRITICAL',
                'message': "DİKKAT: Sertifika CA tarafından İPTAL EDİLMİŞTİR (Revoked)! Bağlantı güvensizdir."
            })
        else:
            ocsp_cs = ocsp_info.get('check_status') or (
                CheckStatus.SKIPPED if ocsp_st == 'SKIPPED'
                else (CheckStatus.NOT_APPLICABLE if ocsp_st == 'NO_OCSP_RESPONDER'
                else (CheckStatus.PASS if ocsp_st == 'GOOD' else CheckStatus.ERROR))
            )
            if ocsp_cs == CheckStatus.ERROR:
                findings.append({
                    'level': 'WARNING',
                    'message': f"OCSP iptal doğrulaması tamamlanamadı: {ocsp_info.get('message', ocsp_st)}"
                })

        # 3b. CRL İptal Durumu
        crl_info = cert_info.get('crl', {}) or {}
        crl_st = crl_info.get('status')
        if crl_st == 'REVOKED':
            score = 0
            crl_cs = CheckStatus.FAIL
            findings.append({
                'level': 'CRITICAL',
                'message': f"DİKKAT: Sertifika CRL (Certificate Revocation List) listesinde İPTAL EDİLMİŞTİR! {crl_info.get('message', '')}"
            })
        else:
            crl_cs = crl_info.get('check_status') or (
                CheckStatus.SKIPPED if crl_st == 'SKIPPED'
                else (CheckStatus.NOT_APPLICABLE if crl_st == 'NO_CRL_URL'
                else (CheckStatus.PASS if crl_st == 'GOOD' else CheckStatus.ERROR))
            )
            if crl_cs == CheckStatus.ERROR:
                findings.append({
                    'level': 'WARNING',
                    'message': f"CRL iptal doğrulaması tamamlanamadı: {crl_info.get('message', crl_st)}"
                })

        # 4. Anahtar Boyutu ve Algoritma
        key_size = cert_info.get('public_key_size')
        key_type = cert_info.get('public_key_type', '')
        if isinstance(key_size, int):
            if 'RSA' in key_type and key_size < 2048:
                score -= 30
                findings.append({
                    'level': 'CRITICAL',
                    'message': f"Güvensiz RSA anahtar boyutu ({key_size}-bit). Minimum 2048-bit gereklidir."
                })
            elif 'EC' in key_type and key_size < 256:
                score -= 30
                findings.append({
                    'level': 'CRITICAL',
                    'message': f"Güvensiz Elliptic Curve anahtar boyutu ({key_size}-bit)."
                })

        # 5. İmza Algoritması
        sig_alg = cert_info.get('signature_algorithm', '').lower()
        if 'sha1' in sig_alg or 'md5' in sig_alg:
            score -= 35
            findings.append({
                'level': 'CRITICAL',
                'message': f"Kırılmış/Güvensiz imza algoritması ({sig_alg}). SHA-256 veya üstü kullanılmalıdır."
            })

        # 6. TLS Protokol Sürümü & Protokol Matrisi
        ssl_ver = cert_info.get('ssl_version', '')
        if '1.0' in ssl_ver or '1.1' in ssl_ver:
            score -= 35
            findings.append({
                'level': 'CRITICAL',
                'message': f"Kullanımdan kaldırılmış TLS sürümüyle bağlantı kuruldu ({ssl_ver}). En az TLSv1.2 veya TLSv1.3 gereklidir."
            })

        protocols = cert_info.get('protocols', {}) or {}
        if not isinstance(protocols, dict) or protocols.get('check_status') == CheckStatus.SKIPPED or protocols.get('status') == 'SKIPPED':
            proto_cs = CheckStatus.SKIPPED
        elif protocols.get('check_status') == CheckStatus.ERROR or protocols.get('status') == 'ERROR':
            proto_cs = CheckStatus.ERROR
        else:
            has_10 = bool(protocols.get('TLSv1.0', {}).get('supported'))
            has_11 = bool(protocols.get('TLSv1.1', {}).get('supported'))
            if has_10:
                score -= 30
                findings.append({
                    'level': 'CRITICAL',
                    'message': "Sunucu kullanımdan kaldırılmış güvensiz TLS 1.0 protokolünü destekliyor! (RFC 8996 / PCI-DSS ihlali)"
                })
            if has_11:
                score -= 20
                findings.append({
                    'level': 'CRITICAL',
                    'message': "Sunucu kullanımdan kaldırılmış TLS 1.1 protokolünü destekliyor! (RFC 8996 / PCI-DSS ihlali)"
                })
            if protocols.get('TLSv1.3', {}).get('supported') is False and protocols.get('TLSv1.3', {}).get('client_supported') is True:
                score -= 5
                findings.append({
                    'level': 'INFO',
                    'message': "Modern TLS 1.3 protokolü sunucuda aktif değil, bağlantılar en fazla TLS 1.2 ile sınırlandırılmış."
                })
            proto_cs = CheckStatus.FAIL if (has_10 or has_11) else CheckStatus.PASS

        # Cipher Suite & Perfect Forward Secrecy (PFS)
        cipher_details = cert_info.get('cipher_details', {}) or {}
        if cipher_details:
            if not cipher_details.get('has_pfs'):
                score -= 25
                findings.append({
                    'level': 'CRITICAL',
                    'message': "Aktif şifreleme kümesinde Perfect Forward Secrecy (PFS) desteği yok! Özel anahtar ele geçirilirse geçmiş trafik çözülebilir."
                })
            if cipher_details.get('is_weak'):
                score -= 35
                findings.append({
                    'level': 'CRITICAL',
                    'message': f"Güvensiz/Zayıf simetrik şifreleme kümesi tespit edildi: {cipher_details.get('name')}"
                })

        legacy = cert_info.get('legacy_ciphers', {}) or {}
        if not isinstance(legacy, dict) or legacy.get('check_status') == CheckStatus.SKIPPED or legacy.get('status') == 'SKIPPED':
            legacy_cs = CheckStatus.SKIPPED
        elif legacy.get('check_status') == CheckStatus.ERROR or legacy.get('status') == 'ERROR':
            legacy_cs = CheckStatus.ERROR
        else:
            if legacy.get('static_rsa_accepted'):
                score -= 5
                findings.append({
                    'level': 'WARNING',
                    'message': f"Sunucu PFS desteği olmayan eski statik RSA şifreleme kümelerini kabul ediyor ({legacy.get('static_rsa_cipher')})."
                })
            legacy_cs = CheckStatus.FAIL if (legacy.get('static_rsa_accepted') or legacy.get('cbc_accepted')) else CheckStatus.PASS

        # 7. SAN Domain Eşleşmesi (Özel SNI, Büyük/Küçük Harf Duyarsız ve IPv4/IPv6 Destekli)
        expected_host = _normalize_host_ascii(cert_info.get('sni') or cert_info.get('domain') or '').lower()
        san = cert_info.get('san', {}) or {}
        dns_names = [d.lower().strip().rstrip('.') for d in san.get('DNS', [])]
        ip_names = [str(ip).lower().strip() for ip in san.get('IP', [])]
        matched = True

        if expected_host:
            matched = False
            expected_clean = expected_host.rstrip('.')
            expected_ip = None
            try:
                expected_ip = str(ipaddress.ip_address(expected_host))
            except ValueError:
                pass

            if expected_ip:
                if expected_ip.lower() in ip_names or expected_host in ip_names:
                    matched = True
            else:
                for d in dns_names:
                    if self._hostname_matches_pattern(expected_clean, d):
                        matched = True
                        break

            if not matched and not dns_names and not ip_names:
                cn = (cert_info.get('subject', {}).get('common_name') or '').lower().strip().rstrip('.')
                if cn and self._hostname_matches_pattern(expected_clean, cn):
                    matched = True

            if not matched:
                score -= 40
                findings.append({
                    'level': 'CRITICAL',
                    'message': f"Hedef domain/IP ('{cert_info.get('sni') or cert_info.get('domain')}') sertifikanın SAN/CN bilgileriyle uyuşmuyor!"
                })

        # 8. HSTS Durumu
        hsts = cert_info.get('hsts', {}) or {}
        hsts_cs = hsts.get('check_status')
        if hsts_cs is None:
            if cert_info.get('starttls'):
                hsts_cs = CheckStatus.NOT_APPLICABLE
            elif hsts.get('enabled'):
                hsts_cs = CheckStatus.PASS
            else:
                hsts_cs = CheckStatus.FAIL

        if hsts_cs in (CheckStatus.SKIPPED, CheckStatus.NOT_APPLICABLE):
            pass
        elif hsts_cs == CheckStatus.ERROR:
            findings.append({
                'level': 'WARNING',
                'message': f"HSTS başlığı denetlenemedi: {hsts.get('status', 'Bağlantı/SSL hatası')}"
            })
        elif not hsts.get('enabled'):
            score -= 10
            if hsts.get('disabled_by_zero'):
                hsts_msg = "HSTS max-age=0 ile açıkça devre dışı bırakılmış. SSL Striping saldırılarına karşı risklidir."
            elif hsts.get('malformed'):
                hsts_msg = f"HSTS başlığı hatalı biçimlendirilmiş veya max-age geçersiz ({hsts.get('header')})."
            else:
                hsts_msg = "HSTS (Strict-Transport-Security) başlığı eksik. SSL Striping saldırılarına karşı risklidir."
            findings.append({'level': 'INFO', 'message': hsts_msg})
        elif hsts.get('max_age') is not None and hsts.get('max_age') < 15768000:
            score -= 5
            findings.append({
                'level': 'INFO',
                'message': "HSTS max-age süresi 6 aydan kısa. Önerilen süre en az 1 yıl (31536000 saniye)."
            })

        # 9. Certificate Transparency
        ct = cert_info.get('certificate_transparency', {}) or {}
        ct_cs = ct.get('check_status') or (CheckStatus.PASS if ct.get('supported') else CheckStatus.FAIL)
        if not ct.get('supported'):
            score -= 5
            findings.append({
                'level': 'INFO',
                'message': "Sertifikada gömülü SCT (Certificate Transparency) kaydı bulunamadı."
            })

        # 9b. DNS CAA Kaydı Doğrulaması (RFC 6844 / RFC 8659)
        caa_info = cert_info.get('caa', {}) or {}
        caa_cs = caa_info.get('check_status')
        if caa_cs is None:
            if caa_info.get('status') == 'SKIPPED':
                caa_cs = CheckStatus.SKIPPED
            elif not caa_info.get('supported'):
                caa_cs = CheckStatus.NOT_APPLICABLE
            elif caa_info.get('matched') is True:
                caa_cs = CheckStatus.PASS
            elif caa_info.get('matched') is False:
                caa_cs = CheckStatus.FAIL
            else:
                caa_cs = CheckStatus.ERROR

        if caa_info.get('supported'):
            if caa_info.get('matched') is False:
                score -= 20
                findings.append({
                    'level': 'CRITICAL',
                    'message': f"DNS CAA İhlali: {caa_info.get('queried_domain')} için CAA kayıtları mevcut ancak düzenleyici CA ({cert_info.get('issuer', {}).get('organization') or cert_info.get('issuer', {}).get('common_name')}) bu yetkili listede bulunmuyor!"
                })
            elif caa_info.get('matched') is True:
                findings.append({
                    'level': 'INFO',
                    'message': f"DNS CAA Güvenliği: CAA kaydı mevcut ({len(caa_info.get('records', []))} kayıt) ve aktif CA ile eşleşiyor."
                })
            elif caa_info.get('unknown_ca'):
                findings.append({
                    'level': 'WARNING',
                    'message': f"DNS CAA Uyarısı: {caa_info.get('status')}"
                })

        # 9c. Genişletilmiş Web Güvenlik Başlıkları
        sec_headers = cert_info.get('security_headers', {}) or {}
        sec_cs = sec_headers.get('check_status') if isinstance(sec_headers, dict) else None
        if sec_cs is None:
            if cert_info.get('starttls'):
                sec_cs = CheckStatus.NOT_APPLICABLE
            elif isinstance(sec_headers, dict) and 'status' in sec_headers:
                sec_cs = CheckStatus.SKIPPED
            elif isinstance(sec_headers, dict) and 'error' in sec_headers:
                sec_cs = CheckStatus.ERROR
            else:
                sec_cs = CheckStatus.PASS

        if (
            isinstance(sec_headers, dict)
            and sec_cs not in (CheckStatus.SKIPPED, CheckStatus.NOT_APPLICABLE, CheckStatus.ERROR)
            and 'status' not in sec_headers
            and 'error' not in sec_headers
        ):
            if not sec_headers.get('csp', {}).get('enabled'):
                score -= 5
                findings.append({
                    'level': 'INFO',
                    'message': "Content-Security-Policy (CSP) başlığı eksik. XSS ve veri sızıntılarına karşı önerilir."
                })
            if not sec_headers.get('x_frame_options', {}).get('enabled'):
                score -= 3
                findings.append({
                    'level': 'INFO',
                    'message': "X-Frame-Options başlığı eksik. Clickjacking saldırılarına karşı risklidir."
                })
            if not sec_headers.get('x_content_type_options', {}).get('enabled'):
                score -= 2
                findings.append({
                    'level': 'INFO',
                    'message': "X-Content-Type-Options: nosniff başlığı eksik. MIME sniffing engellenmelidir."
                })

        score = max(0, min(100, score))

        check_statuses = {
            'trust': trust_cs,
            'ocsp': ocsp_cs,
            'crl': crl_cs,
            'caa': caa_cs,
            'hsts': hsts_cs,
            'security_headers': sec_cs,
            'protocols': proto_cs,
            'legacy_ciphers': legacy_cs,
            'certificate_transparency': ct_cs,
        }

        has_tls10 = bool(
            proto_cs not in (CheckStatus.SKIPPED, CheckStatus.ERROR)
            and isinstance(protocols, dict)
            and protocols.get('TLSv1.0', {}).get('supported')
        )
        has_tls11 = bool(
            proto_cs not in (CheckStatus.SKIPPED, CheckStatus.ERROR)
            and isinstance(protocols, dict)
            and protocols.get('TLSv1.1', {}).get('supported')
        )
        has_tls13 = bool(
            proto_cs not in (CheckStatus.SKIPPED, CheckStatus.ERROR)
            and isinstance(protocols, dict)
            and protocols.get('TLSv1.3', {}).get('supported')
        )
        has_pfs = cipher_details.get('has_pfs', True) if cipher_details else True

        grade, grade_cap, cap_reasons = self._calculate_grade(
            score=score,
            cert_info=cert_info,
            check_statuses=check_statuses,
            has_tls10=has_tls10,
            has_tls11=has_tls11,
            has_tls13=has_tls13,
            has_pfs=has_pfs,
            san_matched=matched
        )

        skipped_checks = [k for k, v in check_statuses.items() if v == CheckStatus.SKIPPED]
        error_checks = [k for k, v in check_statuses.items() if v == CheckStatus.ERROR]
        not_applicable_checks = [k for k, v in check_statuses.items() if v == CheckStatus.NOT_APPLICABLE]
        coverage = {
            'complete': (len(skipped_checks) == 0 and len(error_checks) == 0),
            'skipped_checks': skipped_checks,
            'error_checks': error_checks,
            'not_applicable_checks': not_applicable_checks,
            'grade_cap': grade_cap,
            'grade_cap_reasons': cap_reasons
        }

        if grade_cap and (skipped_checks or error_checks):
            findings.append({
                'level': 'INFO',
                'message': f"Tarama kapsamı nedeniyle maksimum güvenlik derecesi '{grade_cap}' ile sınırlandırıldı: {'; '.join(cap_reasons)}"
            })

        return {
            'score': score,
            'grade': grade,
            'findings': findings,
            'check_statuses': check_statuses,
            'coverage': coverage
        }

    def _evaluate_security(self, cert_info: Dict[str, Any]) -> Tuple[int, str, List[Dict[str, str]]]:
        """Kapsamlı güvenlik puanı (0-100), harf notu (A+, A, B, C, F) ve bulguları hesaplar"""
        details = self._evaluate_security_detailed(cert_info)
        return details['score'], details['grade'], details['findings']

    def _get_name_attributes(self, name: x509.Name) -> Dict[str, str]:
        """Name nesnesinden alanları çıkarır"""
        attributes = {}
        oid_map = {
            NameOID.COMMON_NAME: 'common_name',
            NameOID.ORGANIZATION_NAME: 'organization',
            NameOID.ORGANIZATIONAL_UNIT_NAME: 'organizational_unit',
            NameOID.COUNTRY_NAME: 'country',
            NameOID.STATE_OR_PROVINCE_NAME: 'state',
            NameOID.LOCALITY_NAME: 'locality',
            NameOID.EMAIL_ADDRESS: 'email',
        }
        for attr in name:
            oid_name = attr.oid._name
            key = oid_map.get(attr.oid, oid_name)
            attributes[key] = str(attr.value)
        return attributes

    def _get_san(self, cert: x509.Certificate) -> Dict[str, list]:
        """Subject Alternative Names (SAN) çıkarır"""
        san_dict = {'DNS': [], 'IP': [], 'Email': [], 'URI': []}
        try:
            san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            for san in san_ext:
                if isinstance(san, x509.DNSName):
                    san_dict['DNS'].append(san.value)
                elif isinstance(san, x509.IPAddress):
                    san_dict['IP'].append(str(san.value))
                elif isinstance(san, x509.RFC822Name):
                    san_dict['Email'].append(san.value)
                elif isinstance(san, x509.UniformResourceIdentifier):
                    san_dict['URI'].append(san.value)
        except Exception:
            pass
        return san_dict

    def _get_key_usage(self, key_usage) -> list:
        """Anahtar kullanım yetkilerini listeler"""
        usage_flags = [
            ('digital_signature', 'Dijital İmza'),
            ('content_commitment', 'İçerik Taahhüdü'),
            ('key_encipherment', 'Anahtar Şifreleme'),
            ('data_encipherment', 'Veri Şifreleme'),
            ('key_agreement', 'Anahtar Anlaşması'),
            ('key_cert_sign', 'Sertifika İmzalama (CA)'),
            ('crl_sign', 'CRL İmzalama'),
            ('encipher_only', 'Sadece Şifreleme'),
            ('decipher_only', 'Sadece Deşifreleme'),
        ]
        return [label for attr, label in usage_flags if getattr(key_usage, attr, False)]


class CSVExporter:
    """Sonuçları Excel uyumlu CSV (UTF-8 BOM) formatında dışa aktarır (CSV Formula Injection korumalı)"""

    COLUMNS = [
        "Domain", "Port", "IP Adresi", "Güvenlik Derecesi", "Skor",
        "Güven Durumu", "Hata", "STARTTLS", "SNI", "Ortak Ad (CN)",
        "Düzenleyici (Issuer)", "Başlangıç", "Bitiş", "Kalan Gün",
        "Durum", "Anahtar Tipi", "Anahtar Boyutu (bit)", "İmza Algoritması",
        "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3", "PFS (Forward Secrecy)",
        "Aktif Cipher", "ALPN", "OCSP Durumu", "CRL Durumu", "DNS CAA",
        "HSTS", "CSP", "X-Frame-Options", "X-Content-Type-Options",
        "Bulgu Sayısı", "Kritik Bulgu Sayısı", "Tarama Süresi (sn)"
    ]

    @staticmethod
    def _sanitize_cell(val: Any) -> Any:
        """
        CSV Formula Injection (CWE-1236) koruması:
        Hücre '=' , '+' , '-' , '@' , '\t' veya '\r' ile başlıyorsa formül yürütmeyi engellemek için tek tırnak ekler.
        """
        if isinstance(val, str) and val.startswith(('=', '+', '-', '@', '\t', '\r')):
            return f"'{val}"
        return val

    @classmethod
    def export(cls, results: List[Dict[str, Any]], filepath: str) -> None:
        with open(filepath, 'w', encoding='utf-8-sig', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(cls.COLUMNS)

            for item in results:
                if 'error' in item and 'security_evaluation' not in item:
                    row = [
                        item.get('domain', ''), item.get('port', ''), item.get('ip_address', ''),
                        'FAIL', 0, 'BAŞARISIZ', item.get('error', ''),
                        item.get('starttls', '') or '', item.get('sni', '') or '',
                        '', '', '', '', '', 'HATA', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '',
                        0, 0, item.get('scan_time', 0)
                    ]
                    writer.writerow([cls._sanitize_cell(c) for c in row])
                    continue

                eval_info = item.get('security_evaluation', {})
                grade = eval_info.get('grade', 'N/A')
                score = eval_info.get('score', 0)
                findings = eval_info.get('findings', [])
                crit_count = sum(1 for x in findings if x.get('level') == 'CRITICAL')

                trust = item.get('trust', {})
                trust_str = trust.get('status_text', 'Bilinmiyor')

                subj = item.get('subject', {})
                cn = subj.get('common_name') or subj.get('organization') or ''
                issuer = item.get('issuer', {})
                iss_str = issuer.get('organization') or issuer.get('common_name') or ''

                days = item.get('days_remaining', '')
                status = 'SÜRESİ DOLMUŞ' if item.get('is_expired') else ('YAKINDA DOLACAK' if item.get('is_expiring_soon') else 'GEÇERLİ')

                proto = item.get('protocols', {})
                has_proto = (
                    bool(proto)
                    and proto.get('check_status') != CheckStatus.SKIPPED
                    and proto.get('status') != 'SKIPPED'
                )
                t10 = ('Açık' if proto.get('TLSv1.0', {}).get('supported') else 'Kapalı') if has_proto else 'Atlandı'
                t11 = ('Açık' if proto.get('TLSv1.1', {}).get('supported') else 'Kapalı') if has_proto else 'Atlandı'
                t12 = ('Açık' if proto.get('TLSv1.2', {}).get('supported') else 'Kapalı') if has_proto else 'Atlandı'
                t13 = ('Açık' if proto.get('TLSv1.3', {}).get('supported') else 'Kapalı') if has_proto else 'Atlandı'

                cipher_d = item.get('cipher_details', {})
                pfs = 'Aktif' if cipher_d.get('has_pfs') else 'Pasif'
                act_cipher = cipher_d.get('name', item.get('cipher', {}).get('name', ''))

                alpn = item.get('alpn', {}).get('selected', 'Yok')
                ocsp = item.get('ocsp', {}).get('status', 'Bilinmiyor')
                crl = item.get('crl', {}).get('status', 'Bilinmiyor')
                caa = item.get('caa', {}).get('status', 'Bilinmiyor')

                sec_h = item.get('security_headers', {})
                hsts = item.get('hsts', {}).get('status', 'Eksik')
                if isinstance(sec_h, dict) and 'status' in sec_h:
                    na_or_skip = sec_h.get('status', 'Atlandı')
                    csp = na_or_skip
                    xfo = na_or_skip
                    xcto = na_or_skip
                else:
                    csp = sec_h.get('csp', {}).get('status', 'Eksik') if isinstance(sec_h, dict) else 'Eksik'
                    xfo = sec_h.get('x_frame_options', {}).get('status', 'Eksik') if isinstance(sec_h, dict) else 'Eksik'
                    xcto = sec_h.get('x_content_type_options', {}).get('status', 'Eksik') if isinstance(sec_h, dict) else 'Eksik'

                row = [
                    item.get('domain', ''),
                    item.get('port', ''),
                    item.get('ip_address', ''),
                    grade,
                    score,
                    trust_str,
                    trust.get('error', '') or '',
                    item.get('starttls', '') or 'Yok (HTTPS/TLS)',
                    item.get('sni', '') or '',
                    cn,
                    iss_str,
                    item.get('not_before', ''),
                    item.get('not_after', ''),
                    days,
                    status,
                    item.get('public_key_type', ''),
                    item.get('public_key_size', ''),
                    item.get('signature_algorithm', ''),
                    t10, t11, t12, t13,
                    pfs,
                    act_cipher,
                    alpn,
                    ocsp,
                    crl,
                    caa,
                    hsts,
                    csp,
                    xfo,
                    xcto,
                    len(findings),
                    crit_count,
                    item.get('scan_time', 0)
                ]
                writer.writerow([cls._sanitize_cell(c) for c in row])


class MarkdownExporter:
    """Sonuçları GitHub uyumlu zengin Markdown formatında dışa aktarır"""

    @classmethod
    def export(cls, results: List[Dict[str, Any]], filepath: str) -> None:
        lines = []
        now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        lines.append("# sslpy v2.0 - SSL/TLS Güvenlik ve Denetim Raporu\n")
        lines.append(f"> **Rapor Tarihi:** `{now_str}`  \n> **Platform:** `{platform.system()} {platform.release()}` | **Hedef Sayısı:** `{len(results)}`\n")

        # Özet Tablo
        lines.append("## Genel Güvenlik Özeti\n")
        lines.append("| Hedef | Port | Derece | Skor | Kalan Gün | TLS 1.3 | PFS | HSTS | CAA | Durum |")
        lines.append("|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---|")

        for item in results:
            domain = item.get('domain', 'N/A')
            port = item.get('port', 443)
            if 'error' in item and 'security_evaluation' not in item:
                lines.append(f"| `{domain}` | `{port}` | **FAIL** | 0 | - | - | - | - | - | ❌ `{item.get('error')}` |")
                continue

            ev = item.get('security_evaluation', {})
            grade = ev.get('grade', 'F')
            score = ev.get('score', 0)
            days = item.get('days_remaining', 0)
            proto_d = item.get('protocols', {})
            has_proto = (
                bool(proto_d)
                and proto_d.get('check_status') != CheckStatus.SKIPPED
                and proto_d.get('status') != 'SKIPPED'
            )
            t13 = ("✅ Açık" if proto_d.get('TLSv1.3', {}).get('supported') else "❌ Kapalı") if has_proto else "⚪ Atlandı"
            pfs = "✅ Aktif" if item.get('cipher_details', {}).get('has_pfs') else "❌ Pasif"
            hsts_d = item.get('hsts', {})
            hsts_cs = hsts_d.get('check_status')
            if hsts_d.get('enabled'):
                hsts = "✅ Aktif"
            elif hsts_cs == CheckStatus.NOT_APPLICABLE:
                hsts = "➖ Uygulanamaz"
            elif hsts_cs == CheckStatus.SKIPPED:
                hsts = "⚪ Atlandı"
            elif hsts_d.get('disabled_by_zero'):
                hsts = "❌ Devre Dışı (max-age=0)"
            elif hsts_d.get('malformed'):
                hsts = "❌ Geçersiz Başlık"
            elif hsts_cs == CheckStatus.ERROR:
                hsts = "⚠️ Hata"
            else:
                hsts = "⚠️ Eksik"
            caa_d = item.get('caa', {})
            if caa_d.get('check_status') == CheckStatus.SKIPPED:
                caa = "⚪ Atlandı"
            elif caa_d.get('supported'):
                if caa_d.get('matched') is True:
                    caa = "✅ Onaylı"
                elif caa_d.get('matched') is False:
                    caa = "⚠️ Uyuşmuyor"
                else:
                    caa = "❓ Bilinmeyen CA"
            else:
                caa = "ℹ️ Yok"
            status = "❌ Süresi Dolmuş" if item.get('is_expired') else ("⚠️ Yakında Dolacak" if item.get('is_expiring_soon') else "✅ Geçerli")

            lines.append(f"| `{domain}` | `{port}` | **`{grade}`** | **{score}/100** | {days} | {t13} | {pfs} | {hsts} | {caa} | {status} |")

        lines.append("\n---\n")

        # Hedef Detayları
        for item in results:
            domain = item.get('domain', 'N/A')
            port = item.get('port', 443)
            lines.append(f"## Hedef: {domain}:{port}\n")

            if 'error' in item and 'security_evaluation' not in item:
                lines.append(f"> [!CAUTION]\n> **Tarama Hatası:** {item.get('error')}\n\n")
                continue

            ev = item.get('security_evaluation', {})
            grade = ev.get('grade', 'F')
            score = ev.get('score', 0)
            trust = item.get('trust', {})
            cipher_d = item.get('cipher_details', {})
            proto = item.get('protocols', {})

            if grade in ('A+', 'A'):
                alert_type = "NOTE"
            elif grade == 'B':
                alert_type = "TIP"
            elif grade == 'C':
                alert_type = "WARNING"
            else:
                alert_type = "CAUTION"

            lines.append(f"> [!{alert_type}]")
            lines.append(f"> **Güvenlik Derecesi:** **{grade}** ({score}/100 Puan)  ")
            lines.append(f"> **Güven Doğrulaması:** {trust.get('status_text', 'N/A')}  ")
            if item.get('starttls'):
                lines.append(f"> **STARTTLS:** {item.get('starttls').upper()} el sıkışması kullanıldı  ")
            if item.get('sni'):
                lines.append(f"> **Özel SNI:** `{item.get('sni')}`  ")
            lines.append(f"> **IP Adresi:** `{item.get('ip_address', 'N/A')}` | **Tarama Süresi:** `{item.get('scan_time', 0)} sn`\n")

            # Sertifika Bilgileri Tablosu
            subj = item.get('subject', {})
            iss = item.get('issuer', {})
            lines.append("### Sertifika ve Kimlik Bilgileri\n")
            lines.append("| Parametre | Değer |")
            lines.append("|:---|:---|")
            lines.append(f"| **Ortak Ad (CN)** | `{subj.get('common_name', 'N/A')}` |")
            lines.append(f"| **Kurum (O)** | `{subj.get('organization', 'N/A')}` |")
            lines.append(f"| **Düzenleyen CA** | `{iss.get('organization') or iss.get('common_name') or 'N/A'}` |")
            lines.append(f"| **Seri No** | `{item.get('serial_number', 'N/A')}` |")
            lines.append(f"| **Geçerlilik Başlangıcı** | `{item.get('not_before', 'N/A')}` |")
            lines.append(f"| **Geçerlilik Bitişi** | `{item.get('not_after', 'N/A')}` ({item.get('days_remaining')} gün kaldı) |")
            lines.append(f"| **Açık Anahtar** | `{item.get('public_key_type')} {item.get('public_key_size')}-bit` |")
            lines.append(f"| **İmza Algoritması** | `{item.get('signature_algorithm', 'N/A')}` |")
            lines.append(f"| **SHA-256 Özeti** | `{item.get('fingerprint_sha256', 'N/A')}` |\n")

            # Protokol ve El Sıkışma Matrisi Tablosu
            lines.append("### Protokol ve Şifreleme (Handshake Matrix)\n")
            if not proto or proto.get('check_status') == CheckStatus.SKIPPED or proto.get('status') == 'SKIPPED':
                lines.append("> *El sıkışma matrisi ve cipher testleri atlandı (`--no-matrix` aktif).*\n")
            else:
                lines.append("| Protokol | Durum | Şifreleme Kümesi (Cipher) |")
                lines.append("|:---|:---:|:---|")
                for p_key, p_lbl in [('TLSv1.0', 'TLS 1.0'), ('TLSv1.1', 'TLS 1.1'), ('TLSv1.2', 'TLS 1.2'), ('TLSv1.3', 'TLS 1.3')]:
                    p_info = proto.get(p_key, {})
                    if p_info.get('supported'):
                        status_badge = "🔴 Açık (Güvensiz)" if p_lbl in ['TLS 1.0', 'TLS 1.1'] else "🟢 Açık"
                        c_name = p_info.get('cipher') or 'Bilinmiyor'
                    else:
                        status_badge = "🟢 Kapalı (Güvenli)" if p_lbl in ['TLS 1.0', 'TLS 1.1'] else "⚪ Kapalı"
                        c_name = "-"
                    lines.append(f"| **{p_lbl}** | {status_badge} | `{c_name}` |")

            lines.append(f"\n- **Aktif Anlaşma:** `{cipher_d.get('name', 'N/A')}` ({cipher_d.get('bits', 0)}-bit)")
            lines.append(f"- **PFS Durumu:** {'✅ ' + cipher_d.get('pfs_status', 'Aktif') if cipher_d.get('has_pfs') else '❌ Pasif (PFS Yok)'}")
            lines.append(f"- **ALPN Protokolü:** `{item.get('alpn', {}).get('status', 'N/A')}`\n")

            # Güvenlik Kontrolleri
            lines.append("### İleri Düzey Güvenlik Kontrolleri\n")
            ocsp = item.get('ocsp', {})
            crl = item.get('crl', {})
            caa = item.get('caa', {})
            sec_h = item.get('security_headers', {})

            lines.append(f"- **OCSP Durumu:** `{ocsp.get('message', ocsp.get('status', 'N/A'))}`")
            lines.append(f"- **CRL İptal Denetimi:** `{crl.get('message', crl.get('status', 'N/A'))}`")
            lines.append(f"- **DNS CAA Denetimi:** `{caa.get('status', 'N/A')}`")
            lines.append(f"- **HSTS Güvenliği:** `{item.get('hsts', {}).get('status', 'N/A')}`")
            if isinstance(sec_h, dict) and 'status' not in sec_h:
                lines.append(f"- **CSP (Content-Security-Policy):** `{sec_h.get('csp', {}).get('status', 'Eksik')}`")
                lines.append(f"- **X-Frame-Options:** `{sec_h.get('x_frame_options', {}).get('status', 'Eksik')}`")
                lines.append(f"- **X-Content-Type-Options:** `{sec_h.get('x_content_type_options', {}).get('status', 'Eksik')}`")
            lines.append("")

            # Bulgular
            findings = ev.get('findings', [])
            if findings:
                lines.append("### Bulgular ve Güvenlik Tavsiyeleri\n")
                for f in findings:
                    lvl = f.get('level')
                    tag = "🔴 **[KRİTİK]**" if lvl == 'CRITICAL' else ("🟡 **[UYARI]**" if lvl == 'WARNING' else "🔵 **[BİLGİ]**")
                    lines.append(f"- {tag} {f.get('message')}")
                lines.append("")
            else:
                lines.append("✅ **Kritik güvenlik açığı veya konfigürasyon hatası tespit edilmedi.**\n")

            lines.append("---\n")

        with open(filepath, 'w', encoding='utf-8') as f:
            f.write("\n".join(lines))


class HTMLExporter:
    """Tek dosyada bağımsız, modern ve karanlık modlu interaktif HTML Güvenlik Paneli oluşturur"""

    @classmethod
    def export(cls, results: List[Dict[str, Any]], filepath: str) -> None:
        total = len(results)
        count_a = sum(1 for r in results if r.get('security_evaluation', {}).get('grade') in ('A+', 'A'))
        count_b_c = sum(1 for r in results if r.get('security_evaluation', {}).get('grade') in ('B', 'C'))
        count_f = sum(1 for r in results if r.get('security_evaluation', {}).get('grade') == 'F' or 'error' in r)

        scan_time = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        targets_html = []
        for r in results:
            domain = html.escape(str(r.get('domain', 'N/A')))
            port = r.get('port', 443)
            ip = html.escape(str(r.get('ip_address', 'N/A')))
            scan_sec = r.get('scan_time', 0)

            if 'error' in r and 'security_evaluation' not in r:
                err_msg = html.escape(str(r.get('error', 'Bilinmeyen Hata')))
                targets_html.append(f"""
                <div class="target-card grade-f" data-domain="{html.escape(domain.lower(), quote=True)}" data-grade="F">
                    <div class="target-header">
                        <div class="target-title-wrap">
                            <span class="target-domain">{domain}:{port}</span>
                            <span class="chip chip-ip">IP: {ip}</span>
                            <span class="chip chip-fail">BAĞLANTI BAŞARISIZ</span>
                        </div>
                        <div class="grade-badge badge-f">F</div>
                    </div>
                    <div class="error-box">
                        <strong>Hata:</strong> {err_msg}
                    </div>
                </div>
                """)
                continue

            ev = r.get('security_evaluation', {})
            grade = ev.get('grade', 'F')
            score = ev.get('score', 0)
            badge_class = f"badge-{grade.lower().replace('+', 'plus')}"

            # Trust
            trust = r.get('trust', {})
            is_tr = trust.get('is_trusted')
            if is_tr is True:
                trust_chip = '<span class="chip chip-success">Zincir Doğrulandı (CA OK)</span>'
            elif is_tr is False:
                trust_chip = f'<span class="chip chip-danger">Güvensiz: {html.escape(str(trust.get("error")))}</span>'
            else:
                trust_chip = '<span class="chip chip-warning">Doğrulama Atlandı (--no-verify)</span>'

            # Days remaining
            days = r.get('days_remaining', 0)
            if r.get('is_expired'):
                days_chip = f'<span class="chip chip-danger">Süresi Dolmuş ({abs(days)} gün)</span>'
            elif r.get('is_expiring_soon'):
                days_chip = f'<span class="chip chip-warning">Yakında Dolacak ({days} gün)</span>'
            else:
                days_chip = f'<span class="chip chip-success">Geçerli ({days} gün)</span>'

            # Meta chips
            extra_chips = []
            if r.get('starttls'):
                extra_chips.append(f'<span class="chip chip-info">STARTTLS: {html.escape(str(r["starttls"]).upper())}</span>')
            if r.get('sni'):
                extra_chips.append(f'<span class="chip chip-info">SNI: {html.escape(str(r["sni"]))}</span>')
            if r.get('proxy'):
                extra_chips.append(f'<span class="chip chip-info">Proxy: {html.escape(str(r["proxy"]))}</span>')

            # Protocol Matrix Pills
            proto = r.get('protocols', {})
            proto_items = [('TLS 1.0', 'TLSv1.0'), ('TLS 1.1', 'TLSv1.1'), ('TLS 1.2', 'TLSv1.2'), ('TLS 1.3', 'TLSv1.3')]
            matrix_html = []
            if not proto or proto.get('check_status') == CheckStatus.SKIPPED or proto.get('status') == 'SKIPPED':
                matrix_html.append('<div class="proto-pill proto-pill-muted" style="grid-column: span 4; text-align: center;"><span>El Sıkışma Matrisi</span><strong>Atlandı (--no-matrix)</strong></div>')
            else:
                for label, key in proto_items:
                    p_data = proto.get(key, {})
                    supp = p_data.get('supported')
                    if supp:
                        cls_name = "proto-pill-danger" if label in ('TLS 1.0', 'TLS 1.1') else "proto-pill-success"
                        matrix_html.append(f'<div class="proto-pill {cls_name}"><span>{label}</span><strong>Açık</strong></div>')
                    else:
                        cls_name = "proto-pill-safe-off" if label in ('TLS 1.0', 'TLS 1.1') else "proto-pill-muted"
                        matrix_html.append(f'<div class="proto-pill {cls_name}"><span>{label}</span><strong>Kapalı</strong></div>')
            proto_grid_html = "".join(matrix_html)

            # Cipher & PFS
            cipher_d = r.get('cipher_details', {})
            pfs_badge = '<span class="status-pill status-ok">Aktif (PFS)</span>' if cipher_d.get('has_pfs') else '<span class="status-pill status-warn">Pasif (PFS Yok)</span>'
            alpn_badge = html.escape(str(r.get('alpn', {}).get('status', 'Yok')))

            # Chain info
            chain = r.get('chain', [])
            chain_html = []
            for c in chain:
                idx = c.get('index', 0)
                role = html.escape(str(c.get('role', 'CA')))
                cn = html.escape(str(c.get('subject', {}).get('common_name') or c.get('subject', {}).get('organization') or 'N/A'))
                c_ktype = html.escape(str(c.get('public_key_type', '')))
                c_ksize = str(c.get('public_key_size', ''))
                chain_html.append(f"""
                <div class="chain-node">
                    <span class="chain-step">#{idx}</span>
                    <div class="chain-info">
                        <strong>{role}:</strong> {cn}
                        <div class="chain-meta">{c_ktype} {c_ksize}-bit | Kalan: {c.get('days_remaining')} gün</div>
                    </div>
                </div>
                """)
            chain_list_html = "".join(chain_html)

            # Security controls
            ocsp = r.get('ocsp', {})
            ocsp_st_raw = ocsp.get('status', 'Bilinmiyor')
            ocsp_st = html.escape(str(ocsp_st_raw))
            if ocsp_st_raw == 'GOOD':
                ocsp_cls = "status-ok"
            elif ocsp_st_raw == 'REVOKED':
                ocsp_cls = "status-err"
            elif ocsp_st_raw in ('SKIPPED', 'NO_OCSP_RESPONDER'):
                ocsp_cls = "status-muted"
            else:
                ocsp_cls = "status-warn"

            crl = r.get('crl', {})
            crl_st_raw = crl.get('status', 'Bilinmiyor')
            crl_st = html.escape(str(crl_st_raw))
            if crl_st_raw == 'GOOD':
                crl_cls = "status-ok"
            elif crl_st_raw == 'REVOKED':
                crl_cls = "status-err"
            elif crl_st_raw in ('SKIPPED', 'NO_CRL_URL'):
                crl_cls = "status-muted"
            else:
                crl_cls = "status-warn"

            caa = r.get('caa', {})
            if caa.get('check_status') == CheckStatus.SKIPPED:
                caa_st = "Atlandı"
                caa_cls = "status-muted"
            elif caa.get('supported'):
                if caa.get('matched') is True:
                    caa_st = "Onaylı"
                    caa_cls = "status-ok"
                elif caa.get('matched') is False:
                    caa_st = "Uyuşmuyor!"
                    caa_cls = "status-err"
                else:
                    caa_st = "Bilinmeyen CA"
                    caa_cls = "status-warn"
            else:
                caa_st = "Kayıt Yok"
                caa_cls = "status-muted"

            hsts = r.get('hsts', {})
            hsts_cs = hsts.get('check_status')
            if hsts.get('enabled'):
                hsts_st = "Aktif"
                hsts_cls = "status-ok"
            elif hsts_cs == CheckStatus.NOT_APPLICABLE:
                hsts_st = "Uygulanamaz"
                hsts_cls = "status-muted"
            elif hsts_cs == CheckStatus.SKIPPED:
                hsts_st = "Atlandı"
                hsts_cls = "status-muted"
            elif hsts.get('disabled_by_zero'):
                hsts_st = "Devre Dışı (max-age=0)"
                hsts_cls = "status-err"
            elif hsts.get('malformed'):
                hsts_st = "Geçersiz Başlık"
                hsts_cls = "status-err"
            elif hsts_cs == CheckStatus.ERROR:
                hsts_st = "Hata"
                hsts_cls = "status-warn"
            else:
                hsts_st = "Eksik"
                hsts_cls = "status-warn"

            sec_h = r.get('security_headers', {})
            sec_cs = sec_h.get('check_status') if isinstance(sec_h, dict) else None
            if sec_cs in (CheckStatus.NOT_APPLICABLE, CheckStatus.SKIPPED):
                lbl = "Uygulanamaz" if sec_cs == CheckStatus.NOT_APPLICABLE else "Atlandı"
                csp_st, csp_cls = lbl, "status-muted"
                xfo_st, xfo_cls = lbl, "status-muted"
            elif sec_cs == CheckStatus.ERROR:
                csp_st, csp_cls = "Hata", "status-warn"
                xfo_st, xfo_cls = "Hata", "status-warn"
            else:
                csp_st = "Aktif" if sec_h.get('csp', {}).get('enabled') else "Eksik"
                csp_cls = "status-ok" if sec_h.get('csp', {}).get('enabled') else "status-muted"
                xfo_st = "Aktif" if sec_h.get('x_frame_options', {}).get('enabled') else "Eksik"
                xfo_cls = "status-ok" if sec_h.get('x_frame_options', {}).get('enabled') else "status-muted"

            # Findings
            findings = ev.get('findings', [])
            findings_html = []
            for f in findings:
                lvl = f.get('level', 'INFO')
                lvl_cls = "finding-crit" if lvl == 'CRITICAL' else ("finding-warn" if lvl == 'WARNING' else "finding-info")
                lvl_lbl = "KRİTİK" if lvl == 'CRITICAL' else ("UYARI" if lvl == 'WARNING' else "BİLGİ")
                findings_html.append(f"""
                <div class="finding-item {lvl_cls}">
                    <span class="finding-badge">{lvl_lbl}</span>
                    <span class="finding-text">{html.escape(str(f.get('message', '')))}</span>
                </div>
                """)
            findings_list_html = "".join(findings_html) if findings_html else '<div class="finding-empty">✅ Kritik güvenlik açığı veya konfigürasyon hatası tespit edilmedi.</div>'

            # Subject & Issuer
            subj_cn = html.escape(str(r.get('subject', {}).get('common_name') or 'N/A'))
            iss_org = html.escape(str(r.get('issuer', {}).get('organization') or r.get('issuer', {}).get('common_name') or 'N/A'))
            fp256 = html.escape(str(r.get('fingerprint_sha256', 'N/A')))
            k_type = html.escape(str(r.get('public_key_type', 'N/A')))
            k_size = str(r.get('public_key_size', 'N/A'))
            sig_alg = html.escape(str(r.get('signature_algorithm', 'N/A')))

            targets_html.append(f"""
            <div class="target-card grade-{grade.lower().replace('+', 'plus')}" data-domain="{html.escape(domain.lower(), quote=True)}" data-grade="{html.escape(grade, quote=True)}">
                <div class="target-header">
                    <div class="target-title-wrap">
                        <div class="target-domain-row">
                            <span class="target-domain">{domain}:{port}</span>
                            <span class="chip chip-ip">IP: {ip}</span>
                            {days_chip}
                            {trust_chip}
                            {' '.join(extra_chips)}
                        </div>
                        <div class="target-sub-row">
                            <span>Düzenleyen: <strong>{iss_org}</strong></span> |
                            <span>Tarama: <strong>{scan_sec} sn</strong></span>
                        </div>
                    </div>
                    <div class="grade-badge {badge_class}">
                        <span class="grade-letter">{grade}</span>
                        <span class="grade-score">{score}/100</span>
                    </div>
                </div>

                <div class="target-body-grid">
                    <!-- Sütun 1: Sertifika ve Anahtar Bilgileri -->
                    <div class="panel-box">
                        <h4 class="panel-title">Sertifika ve Kimlik</h4>
                        <table class="data-table">
                            <tr><td>Ortak Ad (CN):</td><td><strong>{subj_cn}</strong></td></tr>
                            <tr><td>Düzenleyen CA:</td><td>{iss_org}</td></tr>
                            <tr><td>Açık Anahtar:</td><td>{k_type} {k_size}-bit</td></tr>
                            <tr><td>İmza Algoritması:</td><td>{sig_alg}</td></tr>
                            <tr><td>Geçerlilik Bitiş:</td><td>{html.escape(str(r.get('not_after', 'N/A')))}</td></tr>
                            <tr><td>SHA-256 Özeti:</td><td class="code-cell" title="Kopyalamak için tıklayın" data-copy="{fp256}" onclick="navigator.clipboard.writeText(this.getAttribute('data-copy'))">{fp256[:20]}...</td></tr>
                        </table>
                    </div>

                    <!-- Sütun 2: Protokol ve Handshake Matrix -->
                    <div class="panel-box">
                        <h4 class="panel-title">Protokol & Handshake Matrix</h4>
                        <div class="proto-grid">{proto_grid_html}</div>
                        <div class="divider"></div>
                        <table class="data-table">
                            <tr><td>Aktif Cipher:</td><td class="code-cell">{html.escape(str(cipher_d.get('name', 'N/A')))}</td></tr>
                            <tr><td>Forward Secrecy:</td><td>{pfs_badge}</td></tr>
                            <tr><td>ALPN:</td><td>{alpn_badge}</td></tr>
                        </table>
                    </div>

                    <!-- Sütun 3: Güvenlik Denetimleri -->
                    <div class="panel-box">
                        <h4 class="panel-title">Gelişmiş Güvenlik Kontrolleri</h4>
                        <table class="data-table">
                            <tr><td>OCSP Durumu:</td><td><span class="status-pill {ocsp_cls}">{ocsp_st}</span></td></tr>
                            <tr><td>CRL İptal Denetimi:</td><td><span class="status-pill {crl_cls}">{crl_st}</span></td></tr>
                            <tr><td>DNS CAA Kaydı:</td><td><span class="status-pill {caa_cls}">{caa_st}</span></td></tr>
                            <tr><td>HSTS Koruma:</td><td><span class="status-pill {hsts_cls}">{hsts_st}</span></td></tr>
                            <tr><td>CSP (Content-Security):</td><td><span class="status-pill {csp_cls}">{csp_st}</span></td></tr>
                            <tr><td>X-Frame-Options:</td><td><span class="status-pill {xfo_cls}">{xfo_st}</span></td></tr>
                        </table>
                    </div>
                </div>

                <!-- Sertifika Zinciri -->
                <div class="chain-box">
                    <h5 class="chain-title">Sertifika Güven Zinciri ({len(chain)} Sertifika)</h5>
                    <div class="chain-flex">{chain_list_html}</div>
                </div>

                <!-- Bulgular -->
                <div class="findings-box">
                    <h5 class="findings-title">Güvenlik Bulguları ve İyileştirmeler ({len(findings)})</h5>
                    <div class="findings-list">{findings_list_html}</div>
                </div>
            </div>
            """)

        cards_combined = "\n".join(targets_html)

        html_content = f"""<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>sslpy v2.0 - SSL/TLS Güvenlik ve Denetim Raporu</title>
    <style>
        :root {{
            --bg: #090d16;
            --surface: #111827;
            --surface-sub: #1a2234;
            --border: #26334d;
            --text: #f8fafc;
            --text-muted: #94a3b8;
            --blue: #38bdf8;
            --green: #10b981;
            --yellow: #f59e0b;
            --red: #ef4444;
            --font: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            background-color: var(--bg);
            color: var(--text);
            font-family: var(--font);
            line-height: 1.5;
            padding: 24px;
        }}
        .dashboard-container {{ max-width: 1240px; margin: 0 auto; }}
        
        /* Header */
        .dash-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding-bottom: 20px;
            border-bottom: 1px solid var(--border);
            margin-bottom: 24px;
        }}
        .brand-title {{
            font-size: 26px;
            font-weight: 800;
            background: linear-gradient(135deg, #38bdf8 0%, #818cf8 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }}
        .brand-subtitle {{ font-size: 13px; color: var(--text-muted); margin-top: 4px; }}
        
        /* KPI Cards */
        .kpi-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 16px;
            margin-bottom: 24px;
        }}
        .kpi-card {{
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 16px 20px;
            display: flex;
            flex-direction: column;
            gap: 6px;
        }}
        .kpi-label {{ font-size: 13px; color: var(--text-muted); font-weight: 500; }}
        .kpi-value {{ font-size: 30px; font-weight: 800; }}
        .kpi-value.val-blue {{ color: var(--blue); }}
        .kpi-value.val-green {{ color: var(--green); }}
        .kpi-value.val-yellow {{ color: var(--yellow); }}
        .kpi-value.val-red {{ color: var(--red); }}

        /* Toolbar */
        .toolbar {{
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 12px;
            margin-bottom: 24px;
            background: var(--surface);
            padding: 12px 16px;
            border-radius: 10px;
            border: 1px solid var(--border);
        }}
        .search-box {{
            flex: 1;
            min-width: 250px;
            background: var(--surface-sub);
            border: 1px solid var(--border);
            border-radius: 6px;
            padding: 8px 14px;
            color: var(--text);
            font-size: 14px;
            outline: none;
        }}
        .search-box:focus {{ border-color: var(--blue); }}
        .filter-buttons {{ display: flex; gap: 6px; }}
        .btn-filter {{
            background: var(--surface-sub);
            border: 1px solid var(--border);
            color: var(--text-muted);
            padding: 6px 14px;
            border-radius: 6px;
            font-size: 13px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.2s;
        }}
        .btn-filter.active, .btn-filter:hover {{
            background: var(--blue);
            color: #0b0f19;
            border-color: var(--blue);
        }}

        /* Target Cards */
        .target-card {{
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 12px;
            margin-bottom: 20px;
            padding: 20px;
            transition: transform 0.15s ease, border-color 0.15s ease;
        }}
        .target-card:hover {{ border-color: #3b82f6; }}
        
        .target-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--border);
            padding-bottom: 16px;
            margin-bottom: 16px;
        }}
        .target-title-wrap {{ display: flex; flex-direction: column; gap: 6px; }}
        .target-domain-row {{ display: flex; align-items: center; flex-wrap: wrap; gap: 10px; }}
        .target-domain {{ font-size: 20px; font-weight: 700; color: #fff; }}
        .target-sub-row {{ font-size: 13px; color: var(--text-muted); }}

        /* Chips */
        .chip {{
            font-size: 11px;
            font-weight: 600;
            padding: 3px 8px;
            border-radius: 6px;
            text-transform: uppercase;
        }}
        .chip-ip {{ background: #1e293b; color: #94a3b8; border: 1px solid #334155; }}
        .chip-success {{ background: rgba(16, 185, 129, 0.15); color: var(--green); border: 1px solid rgba(16, 185, 129, 0.3); }}
        .chip-warning {{ background: rgba(245, 158, 11, 0.15); color: var(--yellow); border: 1px solid rgba(245, 158, 11, 0.3); }}
        .chip-danger {{ background: rgba(239, 68, 68, 0.15); color: var(--red); border: 1px solid rgba(239, 68, 68, 0.3); }}
        .chip-info {{ background: rgba(56, 189, 248, 0.15); color: var(--blue); border: 1px solid rgba(56, 189, 248, 0.3); }}
        .chip-fail {{ background: #dc2626; color: #fff; }}

        /* Grade Badges */
        .grade-badge {{
            min-width: 72px;
            height: 72px;
            border-radius: 14px;
            display: flex;
            flex-direction: column;
            justify-content: center;
            align-items: center;
            font-weight: 800;
            border: 2px solid transparent;
        }}
        .grade-letter {{ font-size: 26px; line-height: 1; }}
        .grade-score {{ font-size: 11px; opacity: 0.85; margin-top: 2px; }}
        .badge-aplus, .badge-a {{ background: rgba(16, 185, 129, 0.15); color: var(--green); border-color: var(--green); }}
        .badge-b {{ background: rgba(56, 189, 248, 0.15); color: var(--blue); border-color: var(--blue); }}
        .badge-c {{ background: rgba(245, 158, 11, 0.15); color: var(--yellow); border-color: var(--yellow); }}
        .badge-f {{ background: rgba(239, 68, 68, 0.15); color: var(--red); border-color: var(--red); }}

        /* 3-Col Grid */
        .target-body-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(310px, 1fr));
            gap: 16px;
            margin-bottom: 16px;
        }}
        .panel-box {{
            background: var(--surface-sub);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 14px 16px;
        }}
        .panel-title {{ font-size: 14px; color: var(--blue); margin-bottom: 12px; font-weight: 700; }}
        .data-table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
        .data-table td {{ padding: 5px 0; }}
        .data-table td:first-child {{ color: var(--text-muted); width: 45%; }}
        .code-cell {{ font-family: monospace; font-size: 12px; color: #cbd5e1; cursor: pointer; }}
        .code-cell:hover {{ color: var(--blue); }}
        .divider {{ height: 1px; background: var(--border); margin: 10px 0; }}

        /* Protocol Grid */
        .proto-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 6px; margin-bottom: 8px; }}
        .proto-pill {{
            border-radius: 6px;
            padding: 6px 4px;
            text-align: center;
            font-size: 11px;
            display: flex;
            flex-direction: column;
            gap: 2px;
        }}
        .proto-pill-success {{ background: rgba(16, 185, 129, 0.15); color: var(--green); border: 1px solid rgba(16, 185, 129, 0.3); }}
        .proto-pill-danger {{ background: rgba(239, 68, 68, 0.2); color: var(--red); border: 1px solid var(--red); }}
        .proto-pill-safe-off {{ background: rgba(16, 185, 129, 0.08); color: var(--green); border: 1px solid rgba(16, 185, 129, 0.15); opacity: 0.7; }}
        .proto-pill-muted {{ background: #1e293b; color: #64748b; border: 1px solid #334155; }}

        /* Status Pills */
        .status-pill {{ font-size: 11px; font-weight: 600; padding: 2px 7px; border-radius: 4px; }}
        .status-ok {{ background: rgba(16, 185, 129, 0.2); color: var(--green); }}
        .status-warn {{ background: rgba(245, 158, 11, 0.2); color: var(--yellow); }}
        .status-err {{ background: rgba(239, 68, 68, 0.2); color: var(--red); }}
        .status-muted {{ background: #334155; color: #94a3b8; }}

        /* Chain */
        .chain-box {{
            background: var(--surface-sub);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 12px 16px;
            margin-bottom: 16px;
        }}
        .chain-title {{ font-size: 13px; color: #cbd5e1; margin-bottom: 10px; font-weight: 600; }}
        .chain-flex {{ display: flex; flex-direction: column; gap: 8px; }}
        .chain-node {{ display: flex; align-items: center; gap: 12px; font-size: 12px; }}
        .chain-step {{
            background: #273549;
            color: var(--blue);
            font-weight: 700;
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 11px;
        }}
        .chain-meta {{ font-size: 11px; color: var(--text-muted); }}

        /* Findings */
        .findings-box {{
            background: var(--surface-sub);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 14px 16px;
        }}
        .findings-title {{ font-size: 13px; color: #cbd5e1; margin-bottom: 10px; font-weight: 600; }}
        .findings-list {{ display: flex; flex-direction: column; gap: 6px; }}
        .finding-item {{
            display: flex;
            align-items: center;
            gap: 10px;
            padding: 6px 10px;
            border-radius: 6px;
            font-size: 12px;
        }}
        .finding-crit {{ background: rgba(239, 68, 68, 0.1); border-left: 3px solid var(--red); }}
        .finding-warn {{ background: rgba(245, 158, 11, 0.1); border-left: 3px solid var(--yellow); }}
        .finding-info {{ background: rgba(56, 189, 248, 0.1); border-left: 3px solid var(--blue); }}
        .finding-badge {{ font-weight: 700; font-size: 10px; }}
        .finding-empty {{ font-size: 12px; color: var(--green); }}
        .error-box {{ background: rgba(239, 68, 68, 0.15); border: 1px solid var(--red); color: #fca5a5; padding: 12px; border-radius: 8px; font-size: 13px; }}

        /* Footer */
        .dash-footer {{
            text-align: center;
            font-size: 12px;
            color: var(--text-muted);
            margin-top: 30px;
            padding-top: 20px;
            border-top: 1px solid var(--border);
        }}
    </style>
</head>
<body>
    <div class="dashboard-container">
        <!-- Header -->
        <header class="dash-header">
            <div>
                <h1 class="brand-title">sslpy v2.0 Dashboard</h1>
                <div class="brand-subtitle">Kapsamlı SSL/TLS Sertifika ve Güvenlik Denetim Paneli &bull; {scan_time}</div>
            </div>
            <div style="font-size: 12px; color: var(--text-muted); text-align: right;">
                <div>Platform: {platform.system()} {platform.release()}</div>
                <div>Motor: Python {platform.python_version()}</div>
            </div>
        </header>

        <!-- KPI Summary Cards -->
        <section class="kpi-grid">
            <div class="kpi-card">
                <span class="kpi-label">Toplam Taranan Hedef</span>
                <span class="kpi-value val-blue">{total}</span>
            </div>
            <div class="kpi-card">
                <span class="kpi-label">Yüksek Güvenlik (A+ / A)</span>
                <span class="kpi-value val-green">{count_a}</span>
            </div>
            <div class="kpi-card">
                <span class="kpi-label">Orta Güvenlik (B / C)</span>
                <span class="kpi-value val-yellow">{count_b_c}</span>
            </div>
            <div class="kpi-card">
                <span class="kpi-label">Kritik / Başarısız (F)</span>
                <span class="kpi-value val-red">{count_f}</span>
            </div>
        </section>

        <!-- Search & Filter Toolbar -->
        <div class="toolbar">
            <input type="text" id="domainSearch" class="search-box" placeholder="Domain, IP veya port filtrele... (örn: google, 443)">
            <div class="filter-buttons">
                <button class="btn-filter active" data-filter="ALL">Tümü ({total})</button>
                <button class="btn-filter" data-filter="A+">A+</button>
                <button class="btn-filter" data-filter="A">A</button>
                <button class="btn-filter" data-filter="B">B</button>
                <button class="btn-filter" data-filter="C">C</button>
                <button class="btn-filter" data-filter="F">F</button>
            </div>
        </div>

        <!-- Target Cards Container -->
        <main id="cardsContainer">
            {cards_combined}
        </main>

        <footer class="dash-footer">
            sslpy v2.0 &bull; Advanced Cross-Platform SSL/TLS Certificate Security Inspector &bull; Otomatik oluşturuldu.
        </footer>
    </div>

    <script>
        const searchInput = document.getElementById('domainSearch');
        const filterButtons = document.querySelectorAll('.btn-filter');
        let currentFilter = 'ALL';

        function applyFilters() {{
            const query = searchInput.value.trim().toLowerCase();
            const cards = document.querySelectorAll('.target-card');

            cards.forEach(card => {{
                const domain = card.getAttribute('data-domain') || '';
                const grade = card.getAttribute('data-grade') || '';
                const matchesSearch = !query || domain.includes(query);
                const matchesGrade = (currentFilter === 'ALL') || (grade === currentFilter);

                if (matchesSearch && matchesGrade) {{
                    card.style.display = '';
                }} else {{
                    card.style.display = 'none';
                }}
            }});
        }}

        searchInput.addEventListener('input', applyFilters);

        filterButtons.forEach(btn => {{
            btn.addEventListener('click', () => {{
                filterButtons.forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                currentFilter = btn.getAttribute('data-filter');
                applyFilters();
            }});
        }});
    </script>
</body>
</html>"""

        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)


class SSLPyCLI:
    """sslpy Terminal ve Raporlama Arayüzü"""

    def __init__(self, inspector: SSLCertInspector, json_output: bool = False, verbose: bool = False):
        self.inspector = inspector
        self.json_output = json_output
        self.verbose = verbose

    def inspect_target(
        self,
        domain: str,
        port: int = 443,
        no_verify: bool = False,
        check_ocsp: bool = True,
        check_hsts: bool = True,
        check_matrix: bool = True,
        starttls: Optional[str] = None,
        sni: Optional[str] = None,
        check_caa: bool = True,
        check_crl: bool = True,
        check_headers: bool = False
    ) -> Dict[str, Any]:
        """Tek bir hedefi denetler ve sonuç nesnesini döndürür"""
        ascii_domain = _normalize_host_ascii(domain) or domain
        ascii_sni = _normalize_host_ascii(sni) if sni else None

        start_time = time.time()
        cert_info, error = self.inspector.inspect(
            ascii_domain,
            port=port,
            no_verify=no_verify,
            check_ocsp=check_ocsp,
            check_hsts=check_hsts,
            check_matrix=check_matrix,
            starttls=starttls,
            sni=ascii_sni,
            check_caa=check_caa,
            check_crl=check_crl,
            check_headers=check_headers
        )
        elapsed = time.time() - start_time

        if error:
            return {
                'domain': domain,
                'port': port,
                'starttls': starttls,
                'sni': sni,
                'error': error,
                'status': 'FAILED',
                'scan_time': round(elapsed, 2)
            }

        cert_info['scan_time'] = round(elapsed, 2)
        cert_info['scan_timestamp'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        return cert_info

    def print_pretty_report(self, info: Dict[str, Any]) -> None:
        """Görsel ve profesyonel terminal güvenlik raporu"""
        width = 68

        if 'error' in info:
            print(f"\n{Colors.BOLD}{Colors.RED}{'='*width}")
            print(f"  [-] HATA: {info.get('domain')}:{info.get('port')}")
            print(f"  Açıklama: {info.get('error')}")
            print(f"{'='*width}{Colors.RESET}\n")
            return

        domain = info.get('domain', 'N/A')
        port = info.get('port', 443)
        ip = info.get('ip_address', 'N/A')
        scan_time = info.get('scan_time', 0)

        eval_info = info.get('security_evaluation', {})
        score = eval_info.get('score', 0)
        grade = eval_info.get('grade', 'F')

        # Grade Rengi
        if grade in ['A+', 'A']:
            grade_color = f"{Colors.BOLD}{Colors.GREEN}"
        elif grade == 'B':
            grade_color = f"{Colors.BOLD}{Colors.CYAN}"
        elif grade == 'C':
            grade_color = f"{Colors.BOLD}{Colors.YELLOW}"
        else:
            grade_color = f"{Colors.BOLD}{Colors.RED}"

        print(f"\n{Colors.BOLD}{Colors.CYAN}{'═'*width}")
        print("  sslpy v2.0 - KAPSAMLI SSL/TLS GÜVENLİK VE DENETİM RAPORU")
        print(f"{'═'*width}{Colors.RESET}")

        # 1. Genel Hedef ve Skor Başlığı
        print(f"\n{Colors.BOLD}[+] Hedef:{Colors.RESET} {Colors.WHITE}{domain}:{port}{Colors.RESET}  {Colors.DIM}(IP: {ip}){Colors.RESET}")
        if info.get('starttls'):
            print(f"    {Colors.BOLD}STARTTLS Protokolü:{Colors.RESET} {Colors.CYAN}{info['starttls'].upper()}{Colors.RESET}")
        if info.get('sni'):
            print(f"    {Colors.BOLD}Özel SNI Başlığı:{Colors.RESET} {Colors.WHITE}{info['sni']}{Colors.RESET}")
        if info.get('proxy'):
            print(f"    {Colors.BOLD}Proxy Tüneli:{Colors.RESET} {Colors.WHITE}{info['proxy']}{Colors.RESET}")
        print(f"    {Colors.BOLD}Tarama Süresi:{Colors.RESET} {scan_time:.2f} saniye")
        print(f"    {Colors.BOLD}Güvenlik Derecesi:{Colors.RESET} {grade_color}[ {grade} ] ({score}/100 Puan){Colors.RESET}")

        # 2. Güven ve Doğrulama Durumu (Kök CA)
        trust = info.get('trust', {})
        if trust.get('is_trusted') is True:
            trust_badge = f"{Colors.GREEN}[OK] GÜVENİLİR (Sistem Kök Sertifika Zinciri Doğrulandı){Colors.RESET}"
        elif trust.get('is_trusted') is False:
            trust_badge = f"{Colors.RED}[FAIL] GÜVENSİZ / DOĞRULANAMADI ({trust.get('error')}){Colors.RESET}"
        else:
            trust_badge = f"{Colors.YELLOW}[WARN] DOĞRULAMA ATLANDI (--no-verify aktif){Colors.RESET}"
        print(f"    {Colors.BOLD}Doğrulama Durumu:{Colors.RESET} {trust_badge}")

        # 3. Geçerlilik & Süre
        days = info.get('days_remaining', 0)
        if info.get('is_expired'):
            status_badge = f"{Colors.RED}[EXPIRED] SÜRESİ DOLMUŞ ({abs(days)} gün önce){Colors.RESET}"
        elif info.get('is_expiring_soon'):
            status_badge = f"{Colors.YELLOW}[WARN] YAKINDA DOLACAK ({days} gün kaldı){Colors.RESET}"
        else:
            status_badge = f"{Colors.GREEN}[GEÇERLİ] ({days} gün kaldı){Colors.RESET}"

        print(f"    {Colors.BOLD}Sertifika Durumu:{Colors.RESET} {status_badge}")
        print(f"    • Başlangıç: {info.get('not_before')}")
        print(f"    • Bitiş:     {info.get('not_after')}")

        # 4. Sertifika Güven Zinciri (Chain Analysis)
        chain = info.get('chain', [])
        print(f"\n{Colors.BOLD}{Colors.BLUE}[+] Sertifika Güven Zinciri ({len(chain)} Sertifika):{Colors.RESET}")
        for c in chain:
            idx = c.get('index')
            role = c.get('role')
            subj_cn = c.get('subject', {}).get('common_name') or c.get('subject', {}).get('organization') or 'N/A'
            issuer_cn = c.get('issuer', {}).get('common_name') or c.get('issuer', {}).get('organization') or 'N/A'
            k_type = c.get('public_key_type')
            k_size = c.get('public_key_size')
            c_days = c.get('days_remaining')
            prefix = "└─►" if idx == len(chain) - 1 else "├─►"

            role_color = Colors.CYAN if idx == 0 else (Colors.MAGENTA if "Root" in role else Colors.YELLOW)
            print(f"  {prefix} {Colors.BOLD}[{idx}] {role_color}{role}:{Colors.RESET} {subj_cn}")
            print(f"      {Colors.DIM}İmzalayan: {issuer_cn} | Anahtar: {k_type} {k_size}-bit | Kalan: {c_days} gün{Colors.RESET}")

        # 5. Protokol ve Kriptografik El Sıkışma Matrisi (Handshake Matrix)
        protocols = info.get('protocols', {})
        alpn = info.get('alpn', {})
        cipher_det = info.get('cipher_details', {})
        legacy = info.get('legacy_ciphers', {})

        print(f"\n{Colors.BOLD}{Colors.BLUE}[+] Protokol ve Şifreleme Matrisi (Handshake Matrix):{Colors.RESET}")
        if isinstance(protocols, dict) and (protocols.get('check_status') == CheckStatus.SKIPPED or protocols.get('status') == 'SKIPPED'):
            print(f"  • {Colors.DIM}Protokol matrisi ve cipher testleri atlandı (--no-matrix aktif){Colors.RESET}")
        elif isinstance(protocols, dict) and protocols:
            print(f"  • {Colors.BOLD}TLS Protokol Desteği:{Colors.RESET}")
            ver_items = [('TLSv1.0', '1.0'), ('TLSv1.1', '1.1'), ('TLSv1.2', '1.2'), ('TLSv1.3', '1.3')]
            for i, (k, short_name) in enumerate(ver_items):
                prefix = "└─►" if i == len(ver_items) - 1 else "├─►"
                p_data = protocols.get(k, {})
                if p_data.get('supported'):
                    c_name = p_data.get('cipher') or 'Bilinmiyor'
                    if short_name in ['1.0', '1.1']:
                        badge = f"{Colors.RED}[AÇIK - GÜVENSİZ]{Colors.RESET}"
                    elif short_name == '1.3':
                        badge = f"{Colors.GREEN}[AÇIK - EN YÜKSEK GÜVENLİK]{Colors.RESET}"
                    else:
                        badge = f"{Colors.GREEN}[AÇIK]{Colors.RESET}"
                    print(f"    {prefix} {Colors.BOLD}TLS {short_name}:{Colors.RESET} {badge} {Colors.DIM}({c_name}){Colors.RESET}")
                else:
                    if p_data.get('client_supported') is False:
                        badge = f"{Colors.DIM}[İSTEMCİ DESTEKLEMİYOR]{Colors.RESET}"
                    else:
                        badge = f"{Colors.GREEN}[KAPALI - GÜVENLİ]{Colors.RESET}" if short_name in ['1.0', '1.1'] else f"{Colors.YELLOW}[KAPALI]{Colors.RESET}"
                    print(f"    {prefix} {Colors.BOLD}TLS {short_name}:{Colors.RESET} {badge}")

        # ALPN
        if alpn.get('supported'):
            alpn_badge = f"{Colors.GREEN}[OK] {alpn.get('status')}{Colors.RESET}"
        else:
            alpn_badge = f"{Colors.DIM}[INFO] {alpn.get('status', 'Desteklenmiyor')}{Colors.RESET}"
        print(f"  • {Colors.BOLD}ALPN Protokolü:{Colors.RESET} {alpn_badge}")

        # Perfect Forward Secrecy (PFS)
        if cipher_det.get('has_pfs'):
            pfs_badge = f"{Colors.GREEN}[OK] AKTİF ({cipher_det.get('key_exchange')}){Colors.RESET}"
        else:
            pfs_badge = f"{Colors.RED}[UYARI] PASİF (Forward Secrecy Yok!){Colors.RESET}"
        print(f"  • {Colors.BOLD}Perfect Forward Secrecy (PFS):{Colors.RESET} {pfs_badge}")

        # Aktif Şifreleme Kümesi Detayları
        print(f"  • {Colors.BOLD}Aktif Şifreleme Kümesi:{Colors.RESET} {cipher_det.get('name', 'N/A')} ({cipher_det.get('bits', 0)}-bit)")
        print(f"    {Colors.DIM}Anahtar Değişimi: {cipher_det.get('key_exchange')} | Simetrik: {cipher_det.get('encryption')} | MAC: {cipher_det.get('mac')}{Colors.RESET}")

        # Zayıf / Eski Cipher Probları
        if legacy and legacy.get('check_status') != CheckStatus.SKIPPED and legacy.get('status') != 'SKIPPED':
            rsa_badge = f"{Colors.YELLOW}[KABUL EDİLİYOR]{Colors.RESET} {Colors.DIM}({legacy.get('static_rsa_cipher')}){Colors.RESET}" if legacy.get('static_rsa_accepted') else f"{Colors.GREEN}[REDDEDİLDİ - GÜVENLİ]{Colors.RESET}"
            cbc_badge = f"{Colors.YELLOW}[KABUL EDİLİYOR]{Colors.RESET} {Colors.DIM}({legacy.get('cbc_cipher')}){Colors.RESET}" if legacy.get('cbc_accepted') else f"{Colors.GREEN}[REDDEDİLDİ - GÜVENLİ]{Colors.RESET}"
            print(f"  • {Colors.BOLD}Eski/Zayıf Cipher Kabulü:{Colors.RESET}")
            print(f"    ├─► Statik RSA (kRSA - No PFS): {rsa_badge}")
            print(f"    └─► CBC Modu Şifreleme:        {cbc_badge}")

        # 6. İleri Düzey Güvenlik Kontrolleri
        print(f"\n{Colors.BOLD}{Colors.BLUE}[+] İleri Düzey Güvenlik Denetimleri:{Colors.RESET}")

        # OCSP İptal Durumu
        ocsp_data = info.get('ocsp', {})
        ocsp_status = ocsp_data.get('status')
        if ocsp_status == 'GOOD':
            ocsp_badge = f"{Colors.GREEN}[OK] GEÇERLİ (GOOD) - Sertifika iptal edilmemiş{Colors.RESET}"
        elif ocsp_status == 'REVOKED':
            ocsp_badge = f"{Colors.RED}[REVOKED] İPTAL EDİLMİŞ! - Bu sertifika geçersizdir{Colors.RESET}"
        elif ocsp_status == 'NO_OCSP_RESPONDER':
            ocsp_badge = f"{Colors.YELLOW}[INFO] OCSP Responder Yok (CRL Dağıtım Noktaları Mevcut){Colors.RESET}"
        else:
            ocsp_badge = f"{Colors.DIM}[WARN] {ocsp_data.get('message', 'Bilinmiyor')}{Colors.RESET}"
        print(f"  • {Colors.BOLD}OCSP İptal Durumu:{Colors.RESET} {ocsp_badge}")

        # CRL İptal Listesi Denetimi
        crl_data = info.get('crl', {})
        crl_st = crl_data.get('status')
        if crl_st == 'GOOD':
            crl_badge = f"{Colors.GREEN}[OK] GEÇERLİ (CRL listesinde iptal kaydı yok){Colors.RESET}"
        elif crl_st == 'REVOKED':
            crl_badge = f"{Colors.RED}[REVOKED] İPTAL EDİLMİŞ! ({crl_data.get('revocation_date')}){Colors.RESET}"
        elif crl_st == 'NO_CRL_URL':
            crl_badge = f"{Colors.DIM}[INFO] Sertifikada CRL adresi tanımlı değil{Colors.RESET}"
        else:
            crl_badge = f"{Colors.YELLOW}[WARN] {crl_data.get('message', crl_st)}{Colors.RESET}"
        print(f"  • {Colors.BOLD}CRL İptal Listesi:{Colors.RESET} {crl_badge}")

        # DNS CAA Kaydı Denetimi (RFC 6844)
        caa_data = info.get('caa', {})
        if caa_data.get('supported'):
            if caa_data.get('matched') is True:
                caa_badge = f"{Colors.GREEN}[OK] {caa_data.get('status')}{Colors.RESET}"
            elif caa_data.get('matched') is False:
                caa_badge = f"{Colors.RED}[UYARI] {caa_data.get('status')}{Colors.RESET}"
            else:
                caa_badge = f"{Colors.DIM}{caa_data.get('status')}{Colors.RESET}"
        else:
            caa_badge = f"{Colors.DIM}[INFO] {caa_data.get('status', 'CAA kaydı yok')}{Colors.RESET}"
        print(f"  • {Colors.BOLD}DNS CAA Kayıtları:{Colors.RESET} {caa_badge}")

        # HSTS Durumu
        hsts = info.get('hsts', {})
        hsts_cs = hsts.get('check_status')
        if hsts.get('enabled'):
            preload_str = ", preload" if hsts.get('preload') else ""
            sub_str = ", includeSubDomains" if hsts.get('include_subdomains') else ""
            hsts_badge = f"{Colors.GREEN}[OK] AKTİF{Colors.RESET} (max-age={hsts.get('max_age')} [{hsts.get('max_age_days')} gün]{sub_str}{preload_str})"
        elif hsts_cs == CheckStatus.NOT_APPLICABLE:
            hsts_badge = f"{Colors.DIM}[UYGULANAMAZ] {hsts.get('status')}{Colors.RESET}"
        elif hsts_cs == CheckStatus.SKIPPED:
            hsts_badge = f"{Colors.DIM}[ATLANDI] {hsts.get('status')}{Colors.RESET}"
        elif hsts.get('disabled_by_zero'):
            hsts_badge = f"{Colors.RED}[DEVRE DIŞI] {hsts.get('status')}{Colors.RESET}"
        else:
            hsts_badge = f"{Colors.YELLOW}[WARN] EKSİK/GEÇERSİZ{Colors.RESET} {Colors.DIM}({hsts.get('status')}){Colors.RESET}"
        print(f"  • {Colors.BOLD}HSTS Güvenliği:{Colors.RESET} {hsts_badge}")

        # Web Güvenlik Başlıkları
        sec_h = info.get('security_headers', {})
        if isinstance(sec_h, dict) and 'status' not in sec_h and sec_h.get('check_status') not in (CheckStatus.NOT_APPLICABLE, CheckStatus.SKIPPED, CheckStatus.ERROR):
            csp_b = f"{Colors.GREEN}[OK] AKTİF{Colors.RESET}" if sec_h.get('csp', {}).get('enabled') else f"{Colors.YELLOW}[EKSİK]{Colors.RESET}"
            xfo_b = f"{Colors.GREEN}[OK] {sec_h.get('x_frame_options', {}).get('header')}{Colors.RESET}" if sec_h.get('x_frame_options', {}).get('enabled') else f"{Colors.YELLOW}[EKSİK]{Colors.RESET}"
            xcto_b = f"{Colors.GREEN}[OK] nosniff{Colors.RESET}" if sec_h.get('x_content_type_options', {}).get('enabled') else f"{Colors.YELLOW}[EKSİK]{Colors.RESET}"
            print(f"  • {Colors.BOLD}Web Güvenlik Başlıkları:{Colors.RESET}")
            print(f"    ├─► Content-Security-Policy (CSP): {csp_b}")
            print(f"    ├─► X-Frame-Options (Clickjacking): {xfo_b}")
            print(f"    └─► X-Content-Type-Options:         {xcto_b}")

        # Certificate Transparency (CT)
        ct = info.get('certificate_transparency', {})
        if ct.get('supported'):
            ct_badge = f"{Colors.GREEN}[OK] AKTİF{Colors.RESET} ({ct.get('count')} adet gömülü SCT kaydı)"
        else:
            ct_badge = f"{Colors.DIM}[INFO] Gömülü SCT kaydı yok{Colors.RESET}"
        print(f"  • {Colors.BOLD}Certificate Transparency (CT):{Colors.RESET} {ct_badge}")

        # 6. Kimlik & SAN Bilgileri
        print(f"\n{Colors.BOLD}{Colors.BLUE}[+] Sertifika ve Anahtar Detayları:{Colors.RESET}")
        print(f"  • Seri No: {info.get('serial_number', 'N/A')}")
        print(f"  • Açık Anahtar: {info.get('public_key_type')} {info.get('public_key_size')}-bit")
        print(f"  • İmza Algoritması: {info.get('signature_algorithm', 'N/A')}")
        print(f"  • SHA-256 Parmak İzi: {info.get('fingerprint_sha256', 'N/A')}")

        san = info.get('san', {})
        dns_names = san.get('DNS', [])
        if dns_names:
            preview = ", ".join(dns_names[:5])
            if len(dns_names) > 5:
                preview += f" {Colors.DIM}(+{len(dns_names)-5} diğer alan adı){Colors.RESET}"
            print(f"  • SAN DNS ({len(dns_names)} adet): {preview}")

        # 7. Bulgular ve Güvenlik Önerileri
        findings = eval_info.get('findings', [])
        if findings:
            print(f"\n{Colors.BOLD}{Colors.YELLOW}[!] Güvenlik Bulguları ve İyileştirmeler:{Colors.RESET}")
            for f in findings:
                lvl = f.get('level')
                msg = f.get('message')
                if lvl == 'CRITICAL':
                    print(f"  {Colors.RED}[KRİTİK]{Colors.RESET} {msg}")
                elif lvl == 'WARNING':
                    print(f"  {Colors.YELLOW}[UYARI]{Colors.RESET} {msg}")
                else:
                    print(f"  {Colors.CYAN}[BİLGİ]{Colors.RESET} {msg}")
        else:
            print(f"\n{Colors.GREEN}[OK] Mükemmel: Kritik bir güvenlik açığı veya konfigürasyon hatası tespit edilmedi.{Colors.RESET}")

        print(f"{Colors.DIM}{'─'*width}{Colors.RESET}\n")


def parse_target(raw_target: str, default_port: int = 443) -> Optional[Tuple[str, int]]:
    """
    Kullanıcının girdiği URL, domain veya host:port ifadesini güvenle ayrıştırır.
    Örnekler:
      - 'https://example.com/' -> ('example.com', 443)
      - 'https://example.com:8443/login' -> ('example.com', 8443)
      - 'http://example.com' -> ('example.com', 443)
      - 'example.com:8443' -> ('example.com', 8443)
      - 'example.com' -> ('example.com', 443)
      - '[2001:db8::1]:8443' -> ('2001:db8::1', 8443)
    """
    raw = raw_target.strip()
    if not raw or raw.startswith('#'):
        return None

    # Eğer protokol şeması varsa (http://, https:// vb.)
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        host = parsed.hostname or (parsed.netloc.split(':')[0] if parsed.netloc else '')
        host = host.strip('/')
        if not host:
            return None
        try:
            port = parsed.port or default_port
        except ValueError:
            port = default_port
        return host, port

    # Sondaki path/slashes temizle (örn. example.com/test)
    if '/' in raw:
        raw = raw.split('/')[0].strip()

    # IPv6 ayrıştırma: [::1]:8443 veya [2001:db8::1]
    if raw.startswith('['):
        if ']:' in raw:
            host_part, port_part = raw.rsplit(']:', 1)
            port = int(port_part) if (port_part.isdigit() and 1 <= int(port_part) <= 65535) else default_port
            return host_part.lstrip('['), port
        return raw.strip('[]'), default_port

    # Parantezsiz IPv6 adresi (örn. 2001:db8::1 veya ::1) - 2 veya daha fazla iki nokta üst üste içerir
    if raw.count(':') >= 2:
        return raw.strip(), default_port

    # Standart host:port ayrıştırma: example.com:8443
    if ':' in raw:
        parts = raw.rsplit(':', 1)
        if parts[1].isdigit() and 1 <= int(parts[1]) <= 65535:
            return parts[0].strip(), int(parts[1])
        return parts[0].strip(), default_port

    return raw.strip(), default_port


def resolve_output_plan(args: argparse.Namespace) -> Tuple[bool, List[Tuple[str, str]]]:
    """
    CLI çıktı bayrakları (--json, --html, --csv, --markdown, --output) arasındaki
    kombinasyonları ve olası çakışmaları çözümler.
    Dönüş: (stdout_json, [(format_name, filepath), ...])
    """
    ext_to_fmt = {
        '.html': 'html',
        '.htm': 'html',
        '.csv': 'csv',
        '.md': 'markdown',
        '.markdown': 'markdown',
        '.json': 'json',
    }
    default_files = {
        'html': 'sslpy_report.html',
        'csv': 'sslpy_report.csv',
        'markdown': 'sslpy_report.md',
    }
    default_exts = {
        'html': '.html',
        'csv': '.csv',
        'markdown': '.md',
        'json': '.json',
    }

    stdout_json = bool(getattr(args, 'json', False))
    explicit_file_formats: List[str] = []
    if getattr(args, 'html', False):
        explicit_file_formats.append('html')
    if getattr(args, 'csv', False):
        explicit_file_formats.append('csv')
    if getattr(args, 'markdown', False):
        explicit_file_formats.append('markdown')

    output_path = getattr(args, 'output', None)
    file_exports: List[Tuple[str, str]] = []

    if not output_path:
        for fmt in explicit_file_formats:
            file_exports.append((fmt, default_files[fmt]))
        return stdout_json, file_exports

    stem, ext = os.path.splitext(output_path)
    ext_format = ext_to_fmt.get(ext.lower())

    if not explicit_file_formats:
        file_exports.append((ext_format or 'json', output_path))
        return stdout_json, file_exports

    if len(explicit_file_formats) == 1:
        fmt = explicit_file_formats[0]
        if ext_format is not None and ext_format != fmt:
            if ext_format == 'json' and stdout_json:
                file_exports.append(('json', output_path))
                file_exports.append((fmt, f"{stem}{default_exts[fmt]}"))
                return stdout_json, file_exports
            raise ValueError(
                f"Çıktı formatı çakışması: '--{fmt}' bayrağı ile '{output_path}' dosya uzantısı ('{ext}') uyumsuz."
            )
        file_exports.append((fmt, output_path))
        return stdout_json, file_exports

    if ext_format is not None and ext_format not in explicit_file_formats and not (ext_format == 'json' and stdout_json):
        flags = ', '.join(f"--{f}" for f in explicit_file_formats)
        raise ValueError(
            f"Çıktı formatı çakışması: seçilen bayraklar ({flags}) ile '{output_path}' dosya uzantısı ('{ext}') uyumsuz."
        )

    if stdout_json and ext_format == 'json':
        file_exports.append(('json', output_path))
    for fmt in explicit_file_formats:
        if ext_format == fmt:
            file_exports.append((fmt, output_path))
        else:
            file_exports.append((fmt, f"{stem}{default_exts[fmt]}"))

    return stdout_json, file_exports


def main():
    """sslpy CLI Ana Giriş Noktası"""
    parser = argparse.ArgumentParser(
        prog='sslpy',
        description='sslpy v2.0 - Kapsamlı SSL/TLS Sertifika Güvenlik ve Denetim Aracı',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Kullanım Örnekleri:
  sslpy example.com                  # Tek domain kapsamlı analizi
  sslpy example.com:8443             # Özel port ile analiz
  sslpy google.com github.com        # Birden fazla domaini analiz et
  sslpy -f domains.txt               # Dosyadan toplu domain tara
  sslpy -j example.com               # Tekil JSON çıktısı
  sslpy -j google.com github.com     # Birden çok domain için geçerli JSON dizisi çıktısı
  sslpy -j -f domains.txt -o out.json# Sonuçları JSON dosyasına kaydet
  sslpy -n self-signed.badssl.com    # Kök CA doğrulamasını atla (--no-verify)
  sslpy -b example.com               # Renksiz terminal çıktısı
        """
    )

    parser.add_argument('domains', nargs='*', help='Kontrol edilecek domain veya IP adresi')
    parser.add_argument('-p', '--port', type=int, default=443, help='Varsayılan port (varsayılan: 443)')
    parser.add_argument('-f', '--file', help='Domain listesi içeren metin dosyası')
    parser.add_argument('-j', '--json', action='store_true', help='Geçerli JSON formatında çıktı ver')
    parser.add_argument('-o', '--output', help='Çıktıyı belirtilen dosyaya kaydet (.html, .csv, .md, .json)')
    parser.add_argument('-t', '--timeout', type=int, default=5, help='Bağlantı zaman aşımı saniyesi (varsayılan: 5)')
    parser.add_argument('-b', '--no-color', action='store_true', help='Renksiz terminal çıktısı kullan')
    parser.add_argument('-n', '--no-verify', action='store_true', help='Kök CA ve sertifika güven doğrulamasını atla')
    parser.add_argument('--starttls', choices=['smtp', 'imap', 'pop3', 'ftp', 'ldap'], help='Web dışı servisler için STARTTLS el sıkışması (smtp, imap, pop3, ftp, ldap)')
    parser.add_argument('--sni', help='TLS el sıkışmasında kullanılacak özel SNI (Server Name Indication)')
    parser.add_argument('--ca-bundle', help='Özel Kök CA sertifika paketi dosyası (.pem / .crt)')
    parser.add_argument('--proxy', help='HTTP CONNECT Proxy sunucusu (örn: http://127.0.0.1:8080)')
    parser.add_argument('--all-headers', action='store_true', help='Tüm HTTP yanıt başlıklarını analiz et ve raporla')
    parser.add_argument('--no-caa', action='store_true', help='DNS CAA kayıt doğrulamasını atla')
    parser.add_argument('--no-crl', action='store_true', help='CRL iptal listesi indirmesini atla')
    parser.add_argument('--no-matrix', action='store_true', help='Protokol matrisi ve zayıf şifreleme el sıkışma testlerini atla')
    parser.add_argument('--no-ocsp', action='store_true', help='OCSP iptal sorgusunu atla')
    parser.add_argument('--no-hsts', action='store_true', help='HSTS kontrolünü atla')
    parser.add_argument('--html', action='store_true', help='Karanlık modlu interaktif HTML paneli oluştur')
    parser.add_argument('--csv', action='store_true', help='Excel uyumlu CSV (UTF-8 BOM) formatında rapor oluştur')
    parser.add_argument('--markdown', action='store_true', help='GitHub Markdown formatında rapor oluştur')
    parser.add_argument('-v', '--verbose', action='store_true', help='Ayrıntılı hata çıktısı')

    args = parser.parse_args()

    if not (1 <= args.port <= 65535):
        parser.error(f"Geçersiz port numarası: {args.port}. 1-65535 arasında olmalıdır.")
    if args.timeout <= 0:
        parser.error(f"Geçersiz zaman aşımı süresi: {args.timeout}. 0'dan büyük olmalıdır.")

    try:
        stdout_json, file_exports = resolve_output_plan(args)
    except ValueError as e:
        parser.error(str(e))

    # Terminal Renk Ayarları
    setup_terminal_colors(no_color=args.no_color)

    # Port Belirleme: Eğer STARTTLS seçilmiş ve port 443 olarak kalmışsa standart protokole çevir
    effective_default_port = args.port
    if args.starttls and args.port == 443:
        effective_default_port = STARTTLS_DEFAULT_PORTS.get(args.starttls.lower(), 443)

    # Domain Listesini Topla
    target_domains: List[Tuple[str, int]] = []

    if args.file:
        if not os.path.isfile(args.file):
            print(f"{Colors.RED}[-] Dosya bulunamadı: {args.file}{Colors.RESET}")
            sys.exit(1)
        with open(args.file, 'r', encoding='utf-8') as f:
            for line in f:
                target = parse_target(line, default_port=effective_default_port)
                if target:
                    target_domains.append(target)

    for d in args.domains:
        target = parse_target(d, default_port=effective_default_port)
        if target:
            target_domains.append(target)

    if not target_domains:
        parser.print_help()
        sys.exit(1)

    # Başlatıcıyı Kur
    inspector = SSLCertInspector(timeout=args.timeout, proxy=args.proxy, ca_bundle=args.ca_bundle)
    cli = SSLPyCLI(inspector, json_output=args.json, verbose=args.verbose)

    # CLI Açılış Başlığı (Sadece JSON değilse)
    if not args.json:
        print(f"{Colors.BOLD}{Colors.CYAN}")
        print("╔════════════════════════════════════════════════════════════════════╗")
        print("║          sslpy v2.0 - Kapsamlı SSL/TLS Denetleme Aracı             ║")
        print("╚════════════════════════════════════════════════════════════════════╝")
        print(f"{Colors.RESET}")
        print(f"{Colors.DIM}Platform: {platform.system()} {platform.release()} | Python: {platform.python_version()}{Colors.RESET}")
        print(f"{Colors.DIM}Doğrulama Modu: {'Sertifika Doğrulaması Devre Dışı (--no-verify)' if args.no_verify else 'Tam Güven Zinciri Doğrulaması Aktif'}{Colors.RESET}")
        if args.ca_bundle:
            print(f"{Colors.DIM}Özel CA Paketi: {args.ca_bundle}{Colors.RESET}")
        if args.proxy:
            print(f"{Colors.DIM}HTTP CONNECT Proxy: {sanitize_proxy_url(args.proxy)}{Colors.RESET}")
        if args.starttls:
            print(f"{Colors.DIM}STARTTLS Modu: {args.starttls.upper()}{Colors.RESET}")
        if args.sni:
            print(f"{Colors.DIM}Özel SNI: {args.sni}{Colors.RESET}")
        print(f"{Colors.DIM}Protokol Matrisi: {'Devre Dışı (--no-matrix)' if args.no_matrix else 'Aktif (TLS 1.0 - 1.3 & Şifreleme Analizi)'}{Colors.RESET}\n")

    results: List[Dict[str, Any]] = []

    # Tekil Domain
    if len(target_domains) == 1:
        domain, port = target_domains[0]
        res = cli.inspect_target(
            domain,
            port=port,
            no_verify=args.no_verify,
            check_ocsp=not args.no_ocsp,
            check_hsts=not args.no_hsts,
            check_matrix=not args.no_matrix,
            starttls=args.starttls,
            sni=args.sni,
            check_caa=not args.no_caa,
            check_crl=not args.no_crl,
            check_headers=args.all_headers
        )
        results.append(res)
        if not args.json:
            cli.print_pretty_report(res)
    else:
        # Çoklu Domain - Paralel Tarama
        max_workers = min(10, len(target_domains))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_target = {
                executor.submit(
                    cli.inspect_target,
                    domain,
                    port,
                    args.no_verify,
                    not args.no_ocsp,
                    not args.no_hsts,
                    not args.no_matrix,
                    args.starttls,
                    args.sni,
                    not args.no_caa,
                    not args.no_crl,
                    args.all_headers
                ): (domain, port)
                for domain, port in target_domains
            }
            for future in concurrent.futures.as_completed(future_to_target):
                domain, port = future_to_target[future]
                try:
                    res = future.result()
                    results.append(res)
                    if not args.json:
                        cli.print_pretty_report(res)
                except Exception as e:
                    err_res = {'domain': domain, 'port': port, 'error': str(e), 'status': 'FAILED'}
                    results.append(err_res)
                    if not args.json:
                        cli.print_pretty_report(err_res)

    # JSON Çıktısı Yönetimi (Terminal için)
    final_json_output = None
    if stdout_json:
        json_data = results[0] if len(results) == 1 else results
        final_json_output = json.dumps(json_data, indent=2, ensure_ascii=False, default=str)
        print(final_json_output)

    # Dosyaya Kayıt (-o / --output / --html / --csv / --markdown)
    for out_format, out_path in file_exports:
        try:
            if out_format == 'html':
                HTMLExporter.export(results, out_path)
            elif out_format == 'csv':
                CSVExporter.export(results, out_path)
            elif out_format == 'markdown':
                MarkdownExporter.export(results, out_path)
            else:
                with open(out_path, 'w', encoding='utf-8') as out_file:
                    if stdout_json:
                        out_file.write(final_json_output or "")
                    else:
                        out_file.write(json.dumps(results, indent=2, ensure_ascii=False, default=str))

            if not stdout_json:
                print(f"{Colors.GREEN}[+] Sonuçlar '{out_path}' ({out_format.upper()}) dosyasına başarıyla kaydedildi.{Colors.RESET}")
        except Exception as e:
            print(f"{Colors.RED}[-] Dosyaya kaydetme hatası ({out_path}): {str(e)}{Colors.RESET}", file=sys.stderr if stdout_json else sys.stdout)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}[!] İşlem kullanıcı tarafından durduruldu.{Colors.RESET}")
        sys.exit(0)
    except Exception as e:
        print(f"\n{Colors.RED}[-] Beklenmeyen genel hata: {str(e)}{Colors.RESET}")
        sys.exit(1)