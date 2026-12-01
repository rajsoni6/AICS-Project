import ssl
import socket
from datetime import datetime
from config.logger import logger


class SSLRecon:

    def __init__(self, domain):
        self.domain  = domain
        self.results = {}

    def _check_tls_version(self, version_const, label):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE
            ctx.minimum_version = version_const
            ctx.maximum_version = version_const
            with ctx.wrap_socket(socket.socket(), server_hostname=self.domain) as s:
                s.settimeout(4)
                s.connect((self.domain, 443))
                return True
        except Exception:
            return False

    def _get_supported_tls(self):
        supported = []
        versions  = []
        try:
            versions = [
                (ssl.TLSVersion.TLSv1_2, "TLS 1.2"),
                (ssl.TLSVersion.TLSv1_3, "TLS 1.3"),
            ]
        except AttributeError:
            pass

        for const, label in versions:
            if self._check_tls_version(const, label):
                supported.append(label)

        # Check old versions via protocol attempt
        for proto_label in ["TLSv1", "TLSv1.1"]:
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode    = ssl.CERT_NONE
                ctx.options       |= ssl.OP_NO_SSLv2 | ssl.OP_NO_SSLv3
                with ctx.wrap_socket(socket.socket(), server_hostname=self.domain) as s:
                    s.settimeout(3)
                    s.connect((self.domain, 443))
                    ver = s.version()
                    if ver and ver not in supported:
                        supported.append(ver)
            except Exception:
                pass

        return supported

    def analyze(self):
        logger.info(f"[SSL] Analyzing SSL/TLS for: {self.domain}")
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(
                socket.socket(socket.AF_INET), server_hostname=self.domain
            ) as s:
                s.settimeout(6)
                s.connect((self.domain, 443))
                cert   = s.getpeercert()
                cipher = s.cipher()

            expiry_str  = cert.get("notAfter", "")
            issued_str  = cert.get("notBefore", "")
            expiry_date = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z") if expiry_str else None
            days_left   = (expiry_date - datetime.utcnow()).days if expiry_date else None

            subject = dict(x[0] for x in cert.get("subject", []))
            issuer  = dict(x[0] for x in cert.get("issuer", []))
            san     = [ext[1] for ext in cert.get("subjectAltName", [])]

            # Weak cipher detection
            cipher_name   = cipher[0] if cipher else ""
            weak_ciphers  = ["RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "anon"]
            is_weak_cipher = any(w in cipher_name.upper() for w in weak_ciphers)

            # Supported TLS versions
            supported_tls = self._get_supported_tls()
            has_old_tls   = any(v in supported_tls for v in ["TLSv1", "TLSv1.1", "TLS 1.0", "TLS 1.1"])

            self.results = {
                "has_ssl"        : True,
                "subject"        : subject.get("commonName", "N/A"),
                "issuer"         : issuer.get("organizationName", "N/A"),
                "issued_on"      : issued_str,
                "expires_on"     : expiry_str,
                "days_remaining" : days_left,
                "is_expired"     : days_left < 0 if days_left is not None else False,
                "cipher_suite"   : cipher_name,
                "ssl_version"    : cipher[1] if cipher else "N/A",
                "san_domains"    : san,
                "supported_tls"  : supported_tls,
                "weak_cipher"    : is_weak_cipher,
                "old_tls_enabled": has_old_tls,
                "tls_risk"       : "High" if has_old_tls else ("Medium" if is_weak_cipher else "Low"),
            }
            logger.info(f"[SSL] Done. Days left: {days_left}, TLS: {supported_tls}")

        except ssl.SSLError as e:
            self.results = {"has_ssl": False, "error": f"SSL Error: {e}"}
        except Exception as e:
            self.results = {"has_ssl": False, "error": str(e)}
            logger.warning(f"[SSL] Could not connect: {e}")

        return self.results
