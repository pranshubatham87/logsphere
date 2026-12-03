from __future__ import annotations

import ipaddress

import pytest

from logsphere.contracts.errors import Unavailable
from logsphere.notifications.ssrf import (
    BlockedDestination,
    check_address,
    parse_url,
    vet_target,
)

BLOCKED_IPS = [
    "127.0.0.1", "127.1.2.3", "0.0.0.0", "10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255",
    "192.168.1.1", "169.254.169.254", "169.254.0.1", "100.64.0.1", "100.100.100.200", "192.0.0.1",
    "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "239.255.255.250",
    "240.0.0.1", "255.255.255.255", "192.88.99.1",
    "::1", "::", "fe80::1", "fc00::1", "fd00:ec2::254", "ff02::1", "2001:db8::1",
    "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:192.168.0.1",
    "64:ff9b::7f00:1", "2002:7f00:1::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "::7f00:1",
]
ALLOWED_IPS = ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "::ffff:8.8.8.8"]


@pytest.mark.parametrize("address", BLOCKED_IPS)
def test_blocked_addresses(address):
    with pytest.raises(BlockedDestination):
        check_address(ipaddress.ip_address(address), allow_loopback=False)


@pytest.mark.parametrize("address", ALLOWED_IPS)
def test_public_addresses_allowed(address):
    check_address(ipaddress.ip_address(address), allow_loopback=False)


@pytest.mark.parametrize("address", ["127.0.0.1", "::1", "::ffff:127.0.0.1"])
def test_loopback_only_with_the_development_switch(address):
    check_address(ipaddress.ip_address(address), allow_loopback=True)
    # but nothing else private is opened by it
    for other in ("10.0.0.1", "169.254.169.254", "fe80::1"):
        with pytest.raises(BlockedDestination):
            check_address(ipaddress.ip_address(other), allow_loopback=True)


BAD_URLS = [
    "", "   ", "ftp://example.com/", "file:///etc/passwd", "gopher://example.com", "//example.com/",
    "example.com/hook", "https://", "https:///path", "https://user:pw@example.com/",
    "https://example.com@evil.com/", "https://example.com\\@evil.com/", "https://exa mple.com/",
    "https://example.com/\r\nHost: x", "https://example.com:0/", "https://example.com:99999/",
    "https://example.com:abc/", "http://example.com/",  # plain http to a public host
    # numeric host tricks
    "https://2130706433/", "https://0x7f000001/", "https://0x7f.0.0.1/", "https://017700000001/",
    "https://0177.0.0.1/", "https://127.1/", "https://127.0.1/", "https://1.2.3.4.5/",
    "https://4294967295/", "https://0/", "https://0.0.0.0/", "https://127.0.0.1/",
    "https://10.0.0.1/", "https://169.254.169.254/latest/meta-data", "https://100.100.100.200/",
    "https://[::1]/", "https://[::ffff:7f00:1]/", "https://[::ffff:127.0.0.1]/",
    "https://[fe80::1%25eth0]/", "https://[fd00:ec2::254]/", "https://[::]/", "https://[2002:7f00:1::]/",
    "https://[64:ff9b::7f00:1]/", "https://[not-an-ip]/",
    "http://localhost/",  # https required and loopback not enabled
    "https://" + "a" * 300 + ".com/", "https://exa_mple.com/", "https://-bad.com/",
    "https://example.com/" + "a" * 3000,
]


@pytest.mark.parametrize("url", BAD_URLS)
def test_bad_urls_rejected_in_production(url):
    with pytest.raises(BlockedDestination):
        parse_url(url, allow_loopback=False)


@pytest.mark.parametrize(
    "url", ["https://2130706433/", "https://0x7f.0.0.1/", "https://017700000001/", "https://127.1/",
            "https://10.0.0.1/", "https://169.254.169.254/", "https://[::ffff:10.0.0.1]/", "ftp://localhost/"],
)
def test_tricks_stay_rejected_even_in_development(url):
    with pytest.raises(BlockedDestination):
        parse_url(url, allow_loopback=True)


@pytest.mark.parametrize(
    "url,host,port",
    [
        ("https://example.com/hook?x=1", "example.com", 443),
        ("https://EXAMPLE.com.:8443/a/b", "example.com", 8443),
        ("https://8.8.8.8/", "8.8.8.8", 443),
        ("https://[2606:4700:4700::1111]:444/x", "2606:4700:4700::1111", 444),
    ],
)
def test_good_urls(url, host, port):
    t = parse_url(url, allow_loopback=False)
    assert (t.host, t.port) == (host, port) and t.path.startswith("/")


def test_development_allows_http_loopback_only():
    for url in ("http://127.0.0.1:8080/h", "http://localhost:9/h", "https://127.0.0.1/h", "http://[::1]:1/h"):
        parse_url(url, allow_loopback=True)
    with pytest.raises(BlockedDestination):
        parse_url("http://example.com/h", allow_loopback=True)


async def test_vetting_resolves_once_and_requires_every_answer_to_be_allowed():
    calls = []

    def resolver(answers):
        async def resolve(host, port):
            calls.append(host)
            return answers
        return resolve

    target = parse_url("https://hook.example.com/x", allow_loopback=False)
    assert await vet_target(target, allow_loopback=False, resolver=resolver(["8.8.8.8", "1.1.1.1"])) == "8.8.8.8"
    assert calls == ["hook.example.com"]
    for answers in (["10.0.0.5"], ["8.8.8.8", "10.0.0.5"], ["10.0.0.5", "8.8.8.8"],
                    ["::ffff:169.254.169.254"], ["127.0.0.1"], ["fe80::1"], ["garbage"]):
        with pytest.raises(BlockedDestination):
            await vet_target(target, allow_loopback=False, resolver=resolver(answers))
    with pytest.raises(Unavailable):
        await vet_target(target, allow_loopback=False, resolver=resolver([]))
    # a name that resolves to loopback is fine only in development, and mixed answers never are
    await vet_target(target, allow_loopback=True, resolver=resolver(["127.0.0.1"]))
    with pytest.raises(BlockedDestination):
        await vet_target(target, allow_loopback=True, resolver=resolver(["127.0.0.1", "10.0.0.1"]))
    http_target = parse_url("http://localhost:80/x", allow_loopback=True)
    with pytest.raises(BlockedDestination):  # http only to loopback, even by name
        await vet_target(http_target, allow_loopback=True, resolver=resolver(["8.8.8.8"]))
