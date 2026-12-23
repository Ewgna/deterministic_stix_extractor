import pytest

from dstix.classify import classify, is_domain, normalize_label
from dstix.refang import is_defanged, refang


@pytest.mark.parametrize(
    "defanged, plain",
    [
        ("hxxps://evil[.]example[.]com/x", "https://evil.example.com/x"),
        ("hXXp[:]//198[.]51[.]100[.]9/x", "http://198.51.100.9/x"),
        ("h**ps://a(.)b{.}c", "https://a.b.c"),
        ("fxp://files[.]example[.]org", "ftp://files.example.org"),
        ("Pinkipinevazzey[.]pw", "Pinkipinevazzey.pw"),
        ("user[at]example(dot)org", "user@example.org"),
        ("user[@]example\\.org", "user@example.org"),
        ("already.plain.example", "already.plain.example"),
        ("hxxp in prose stays", "hxxp in prose stays"),
    ],
)
def test_refang(defanged, plain):
    assert refang(defanged) == plain
    assert refang(plain) == plain, "refang must be idempotent"
    assert is_defanged(defanged) == (defanged != plain)


def test_refang_preserves_case_except_rewritten_scheme():
    assert refang("HXXPS://EVIL[.]EXAMPLE") == "https://EVIL.EXAMPLE"


@pytest.mark.parametrize(
    "token, label, kind, value, algo, conflict",
    [
        ("4AFDC05708B8B39C82E60ABE3ACE55DB", "MD5", "hash", "4afdc05708b8b39c82e60abe3ace55db", "MD5", None),
        ("3B267FA5E1D1B18411C22E97B367258986E871E5", "TLSH", "hash", "3b267fa5e1d1b18411c22e97b367258986e871e5", "SHA-1", "TLSH"),
        ("ca47c8710c4ffb4908a42bd986b14cddcca39e30bb0b11ed5ca16fe8922a468b", "SHA256", "hash", "ca47c8710c4ffb4908a42bd986b14cddcca39e30bb0b11ed5ca16fe8922a468b", "SHA-256", None),
        ("a" * 64, "SHA3-256", "hash", "a" * 64, "SHA3-256", None),
        ("a" * 128, None, "hash", "a" * 128, "SHA-512", None),
        ("T1" + "A" * 70, None, "hash", "T1" + "A" * 70, "TLSH", None),
        ("98304:SQCt+uKTFy+XHBflMPzidUtyWmk60KAOmG:DCh0BfMEWt66DG", "ssdeep", "hash", "98304:SQCt+uKTFy+XHBflMPzidUtyWmk60KAOmG:DCh0BfMEWt66DG", "SSDEEP", None),
        ("CVE-2023-34362", None, "cve", "CVE-2023-34362", None, None),
        ("cve-2024-0001,", None, "cve", "CVE-2024-0001", None, None),
        ("203[.]0[.]113[.]7", None, "ipv4", "203.0.113.7", None, None),
        ("198.51.100.0/24", None, "ipv4", "198.51.100.0/24", None, None),
        ("198.51.100.77/24", None, "ipv4", "198.51.100.0/24", None, None),
        ("2001:db8::1", None, "ipv6", "2001:db8::1", None, None),
        ("2001:DB8:0:0:0:0:0:1", None, "ipv6", "2001:db8::1", None, None),
        ("Admin[at]Evil-Example[.]com", None, "email", "Admin@evil-example.com", None, None),
        ("hxxps://C2[.]Evil[.]com/Gate.PHP?id=1", None, "url", "https://c2.evil.com/Gate.PHP?id=1", None, None),
        ("hxxp://198[.]51[.]100[.]9/x", None, "url", "http://198.51.100.9/x", None, None),
        ("Pinkipinevazzey[.]pw", None, "domain", "pinkipinevazzey.pw", None, None),
        ("blast-hubs[.]com.", None, "domain", "blast-hubs.com", None, None),
        ("iphlpapi.dll", None, "text", "iphlpapi.dll", None, None),
        ("LummaC2.exe", None, "text", "LummaC2.exe", None, None),
        ("b374.php", None, "text", "b374.php", None, None),
        ("netscan.lic", None, "text", "netscan.lic", None, None),
        ("error.jsp", None, "text", "error.jsp", None, None),
        ("bbscan.py", None, "text", "bbscan.py", None, None),
        ("bbscan[.]py", None, "domain", "bbscan.py", None, None),
        ("files.bbscan.py", None, "domain", "files.bbscan.py", None, None),
        ("_msdcs.cktime.ooguy.com", None, "domain", "_msdcs.cktime.ooguy.com", None, None),
        ("evil.xn--p1ai", None, "domain", "evil.xn--p1ai", None, None),
        ("trust[.]feeee", None, "domain", "trust.feeee", None, None),
        ("trust.feeee", None, "text", "trust.feeee", None, None),
        ("T1566.001", None, "text", "T1566.001", None, None),
        ("-bad.example", None, "text", "-bad.example", None, None),
        ("notahash", None, "text", "notahash", None, None),
        ("1234", None, "text", "1234", None, None),
    ],
)
def test_classify(token, label, kind, value, algo, conflict):
    c = classify(token, label)
    assert (c.kind, c.value, c.algorithm, c.label_conflict) == (kind, value, algo, conflict)


def test_is_observable_flag():
    assert classify("203.0.113.7").is_observable
    assert not classify("CVE-2023-34362").is_observable
    assert not classify("prose").is_observable


def test_normalize_label():
    assert normalize_label(" Sha 256 ") == "SHA-256"
    assert normalize_label("IP Helper API") is None
    assert normalize_label(None) is None


def test_is_domain_edges():
    assert is_domain("a.io")
    assert is_domain("xn--80ak6aa92e.com")
    assert not is_domain("localhost")
    assert not is_domain("a..b")
    assert not is_domain("example.123")
    assert not is_domain("x" * 64 + ".com")
    assert not is_domain("example.notatld")
    assert not is_domain("archive.zip") and is_domain("archive.zip", defanged=True)
