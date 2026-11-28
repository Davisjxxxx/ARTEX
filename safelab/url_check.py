"""Owner-operated, single-URL HTTPS header check; not an agent tool or release gate."""
import argparse
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
from urllib.parse import urlsplit

HEADERS = ("strict-transport-security", "content-security-policy",
           "x-content-type-options", "referrer-policy", "x-frame-options")


def parse_target(url):
    if not isinstance(url, str) or len(url) > 2048 or not url.isascii():
        raise ValueError("invalid URL")
    if any(ord(c) <= 32 or ord(c) == 127 for c in url) or "?" in url or "#" in url:
        raise ValueError("query, fragment or whitespace not allowed")
    parts = urlsplit(url)
    host = parts.hostname or ""
    if (parts.scheme != "https" or parts.netloc not in (host, host + ":443")
            or len(host) > 253 or "." not in host
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                       for label in host.split("."))
            or not re.search(r"[a-z]", host.split(".")[-1])):
        raise ValueError("use a canonical public HTTPS hostname on port 443")
    path = parts.path or "/"
    if (not re.fullmatch(r"/[A-Za-z0-9._~/-]*", path) or "//" in path
            or any(p in (".", "..") for p in path.split("/"))):
        raise ValueError("use a simple exact path")
    return host, path


def public_address(host):
    results = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    addresses = []
    for family, _, _, _, sockaddr in results:
        addr = ipaddress.ip_address(sockaddr[0])
        if (family not in (socket.AF_INET, socket.AF_INET6) or not addr.is_global
                or addr.is_multicast or addr.is_reserved or addr.is_loopback
                or addr.is_link_local or addr.is_unspecified
                or (addr.version == 6 and (addr.ipv4_mapped or addr.sixtofour or addr.teredo
                    or addr in ipaddress.ip_network("64:ff9b::/96")))):
            raise ValueError("non-public or unsupported DNS result")
        addresses.append(str(addr))
    if not addresses:
        raise ValueError("empty DNS result")
    return addresses[0]


class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, address):
        super().__init__(host, 443, timeout=5, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        raw = socket.create_connection((self.address, 443), timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def check(url):
    """Exactly one unauthenticated HEAD; no redirects, body, cookies or proxy."""
    report = {"mode": "MANUAL_PUBLIC_HTTPS_HEAD", "release_authorized": False,
              "integrity_verified": False, "verdict": "HOLD"}
    conn = None
    try:
        host, path = parse_target(url)
        report["target_sha256"] = hashlib.sha256(url.encode("ascii")).hexdigest()
        conn = PinnedHTTPS(host, public_address(host))
        conn.request("HEAD", path, headers={"User-Agent": "SafeLab-Integrity/0.1",
                                            "Connection": "close"})
        response = conn.getresponse()
        report.update(tls="certificate_and_hostname_validated", http_status=response.status,
                      headers={h: "present" if response.getheader(h, "").strip() else "missing"
                               for h in HEADERS},
                      verdict="OBSERVED_ONLY", redirect_followed=False)
    except (ValueError, OSError, http.client.HTTPException):
        report["reason"] = "target_rejected_or_connection_failed"
    finally:
        if conn is not None:
            conn.close()
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True)
    parser.add_argument("--owner-authorized", action="store_true",
                        help="confirm explicit authorization for this exact URL")
    args = parser.parse_args()
    if not args.owner_authorized:
        parser.error("explicit owner authorization is required")
    report = check(args.url)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["verdict"] == "OBSERVED_ONLY" else 1


if __name__ == "__main__":
    raise SystemExit(main())
