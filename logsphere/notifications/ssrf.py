"""SSRF protection for webhook destinations.

Rules (all enforced in code, see tests/notifications/test_ssrf.py):

* The URL is parsed once, strictly: http/https only, no user info, no backslashes or control
  characters, bounded length, valid port.
* Host spellings that some resolvers read as numbers are rejected outright: decimal
  (2130706433), hex (0x7f.1), octal (017700000001) and short forms (127.1). Only canonical
  dotted quads and canonical IPv6 literals count as IP literals.
* Names are resolved once, ALL answers must be allowed (one bad answer rejects the name), and
  the caller connects to the vetted IP itself, so a second DNS answer (rebinding) can never
  redirect the connection.
* An address is allowed only if it is globally routable unicast: loopback, private (RFC 1918,
  ULA), link-local (including 169.254.169.254 and fe80::/10), carrier grade NAT (100.64/10, which
  covers some metadata services), multicast, reserved, unspecified and documentation ranges are
  refused. IPv4-mapped IPv6 (::ffff:a.b.c.d) is judged by its embedded IPv4 address; 6to4, Teredo
  and NAT64 addresses are refused because they smuggle IPv4 addresses.
* Exception: loopback, and plain http to loopback, only when allow_loopback is true
  (settings.env development or test).
* https is required, except http to loopback under allow_loopback.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from logsphere.contracts.errors import Unavailable

MAX_URL_LENGTH = 2048

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str, int], Awaitable[list[str]]]

_NUMERIC_LABEL = re.compile(r"^(0x[0-9a-f]*|[0-9]+)$", re.IGNORECASE)
_FORBIDDEN_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "192.88.99.0/24",  # 6to4 relay anycast
        "2002::/16",  # 6to4
        "2001::/32",  # Teredo
        "64:ff9b::/96",  # NAT64
        "64:ff9b:1::/48",  # local use NAT64
        "100::/64",  # discard
        "fec0::/10",  # deprecated site-local, internal on legacy networks
    )
)


class BlockedDestination(Exception):
    """The destination is not allowed. Permanent: retrying cannot help."""


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str  # lower case, no trailing dot, IDNA encoded
    port: int
    path: str  # path and query, always starting with "/"
    literal: IPAddress | None

    @property
    def host_header(self) -> str:
        default = 443 if self.scheme == "https" else 80
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == default else f"{host}:{self.port}"


def parse_url(url: str, *, allow_loopback: bool) -> Target:
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        raise BlockedDestination("invalid url")
    if any(ord(c) <= 32 or ord(c) == 127 for c in url) or "\\" in url:
        raise BlockedDestination("invalid url")
    try:
        parts = urlsplit(url)
        port = parts.port
        host = parts.hostname
    except ValueError:
        raise BlockedDestination("invalid url") from None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise BlockedDestination("only https is allowed")
    if "@" in parts.netloc:
        raise BlockedDestination("credentials in the url are not allowed")
    if not host:
        raise BlockedDestination("invalid url")
    host = host.rstrip(".").lower()
    if "%" in host:
        raise BlockedDestination("zone identifiers are not allowed")
    literal: IPAddress | None = None
    if ":" in host:
        try:
            literal = ipaddress.IPv6Address(host)
        except ValueError:
            raise BlockedDestination("invalid host") from None
    else:
        try:
            literal = ipaddress.IPv4Address(host)  # strict: canonical dotted quad only
        except ValueError:
            if _NUMERIC_LABEL.match(host.rsplit(".", 1)[-1]):
                raise BlockedDestination("numeric host spelling is not allowed") from None
            try:
                host = host.encode("idna").decode("ascii")
            except UnicodeError:
                raise BlockedDestination("invalid host") from None
            if not re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?", host) or len(host) > 253:
                raise BlockedDestination("invalid host") from None
    if literal is not None:
        host = str(literal)
    if port is None:
        port = 443 if scheme == "https" else 80
    if not 1 <= port <= 65535:
        raise BlockedDestination("invalid port")
    # Percent-encode anything outside ASCII (existing %XX escapes are kept) so the request line
    # is always valid ASCII.
    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    if parts.query:
        path = f"{path}?{quote(parts.query, safe='/%:@!$&' + chr(39) + '()*+,;=-._~?')}"
    target = Target(scheme, host, port, path, literal)
    if scheme == "http" and not (
        allow_loopback and (host == "localhost" or (literal is not None and _unwrap(literal).is_loopback))
    ):
        raise BlockedDestination("only https is allowed")
    if literal is not None:
        check_address(literal, allow_loopback=allow_loopback)
    return target


def _unwrap(ip: IPAddress) -> IPAddress:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def check_address(ip: IPAddress, *, allow_loopback: bool) -> None:
    """Raises BlockedDestination unless ip may be contacted."""
    ip = _unwrap(ip)
    if ip.is_loopback:
        if allow_loopback:
            return
        raise BlockedDestination("destination address is not allowed")
    if (
        not ip.is_global
        or ip.is_multicast
        or ip.is_private
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_unspecified
        or any(ip in net for net in _FORBIDDEN_NETWORKS if net.version == ip.version)
    ):
        raise BlockedDestination("destination address is not allowed")


async def default_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise Unavailable("destination host did not resolve") from None
    seen: list[str] = []
    for family, _type, _proto, _canon, sockaddr in infos:
        if family in (socket.AF_INET, socket.AF_INET6):
            address = sockaddr[0].split("%", 1)[0]
            if address not in seen:
                seen.append(address)
    return seen


async def vet_target(
    target: Target,
    *,
    allow_loopback: bool,
    resolver: Resolver = default_resolver,
    timeout: float = 5.0,
) -> str:
    """The IP address to connect to. Resolves exactly once; every answer must be allowed."""
    if target.literal is not None:
        check_address(target.literal, allow_loopback=allow_loopback)
        return str(target.literal)
    try:
        answers = await asyncio.wait_for(resolver(target.host, target.port), timeout)
    except TimeoutError:
        raise Unavailable("destination host did not resolve in time") from None
    if not answers:
        raise Unavailable("destination host did not resolve")
    parsed: list[IPAddress] = []
    for answer in answers:
        try:
            parsed.append(ipaddress.ip_address(answer))
        except ValueError:
            raise BlockedDestination("destination address is not allowed") from None
    for address in parsed:
        check_address(address, allow_loopback=allow_loopback)
    if target.scheme == "http" and not all(_unwrap(a).is_loopback for a in parsed):
        raise BlockedDestination("only https is allowed")
    return str(parsed[0])
