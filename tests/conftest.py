from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"

# A synthetic page that reproduces every rendering quirk observed on AA25-141B
# (SPEC §2.1): label/value metadata lines, hash table with annotations and a
# mislabeled algorithm, an artifact table of benign DLLs, a defanged domain
# list with capitalization, ATT&CK tactic tables with a TA-id, CVEs in prose,
# a version history, and all four sidecar filename conventions in one page.
SYNTHETIC_HTML = """<!doctype html>
<html><head><title>Synthetic Advisory | CISA</title>
<link rel="canonical" href="https://www.cisa.gov/news-events/cybersecurity-advisories/aa99-001a">
<script>var junk = "[domain-name:value = 'should-not-appear.example']";</script>
</head><body>
<h1>Synthetic Advisory Title</h1>
<div><span>Release Date</span><span>May 21, 2025</span></div>
<div><span>Alert Code</span><span>AA99-001A</span></div>
<h2>Summary</h2>
<p>Actors exploited CVE-2023-34362 and cve-2024-0001 in MOVEit.</p>
<p>Download: <a href="/sites/default/files/2025-05/AA99-001A.stix_.xml">STIX XML</a>
 <a href="/sites/default/files/2025-05/AA99-001A-Synthetic-Advisory.stix_.json">STIX JSON</a>
 <a href="https://www.cisa.gov/sites/default/files/2026-10/AA99-001A-stix.json">alt JSON</a>
 <a href="/sites/default/files/2022-11/AA99-001A.stix">legacy</a>
 <a href="/sites/default/files/2025-05/aa99-001a.pdf">PDF</a>
 <a href="/sites/default/files/2025-05/AA99-001A-Synthetic-Advisory.stix_.json">dup JSON</a></p>
<h2>Technical Details</h2>
<p>The malware beacons to hxxps://c2[.]evil-example[.]com/gate.php and 203[.]0[.]113[.]7.</p>
<p>It downloads <code>load2022.exe</code> from <code>smm2021.net</code> and runs <code>cmd.exe /C ping 111.111.111.111</code>.</p>
<table><caption>Table 5. stage1.exe Properties</caption>
<tr><th>MD5</th><td>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</td></tr>
<tr><th>SHA-256</th><td>bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</td></tr>
<tr><th>Compiler</th><td>MinGW</td></tr>
</table>
<table><tr><th>Resources</th><th>Classes</th><th>Methods</th></tr>
<tr><td>cccccccccccccccccccccccccccccccc</td><td>Main</td><td>Run</td></tr></table>
<h2>Indicators of Compromise</h2>
<p>Disclaimer: vet these indicators before blocking.</p>
<table><caption>Table 6. Executable Hashes</caption>
<tr><th>Executables</th><th>Type</th></tr>
<tr><td>4AFDC05708B8B39C82E60ABE3ACE55DB (Loader.exe from November 2023)</td><td>MD5</td></tr>
<tr><td>3B267FA5E1D1B18411C22E97B367258986E871E5</td><td>TLSH</td></tr>
<tr><td>ca47c8710c4ffb4908a42bd986b14cddcca39e30bb0b11ed5ca16fe8922a468b</td><td>SHA256</td></tr>
<tr><td>98304:SQCt+uKTFy+XHBflMPzidUtyWmk60KAOmG:DCh0BfMEWt66DG</td><td>SSDEEP</td></tr>
<tr><td>4AFDC05708B8B39C82E60ABE3ACE55DB</td><td>MD5</td></tr>
</table>
<table><caption>Table 7. DLL Binaries</caption>
<tr><th>DLL Binaries</th><th>Type</th></tr>
<tr><td>iphlpapi.dll</td><td>IP Helper API</td></tr>
<tr><td>winhttp.dll</td><td>Windows HTTP Services</td></tr>
</table>
<p>The following are domains observed deploying the malware.</p>
<p>Pinkipinevazzey[.]pw</p>
<p>blast-hubs[.]com</p>
<p>Fragnantbui[.]shop</p>
<ul><li>198.51.100.0/24</li><li>2001:db8::1</li><li>admin[at]evil-example[.]com</li><li>hxxp://198[.]51[.]100[.]9/x</li></ul>
<h2>MITRE ATT&amp;CK Tactics and Techniques</h2>
<table><caption>Table 8. Initial Access</caption>
<tr><th>Technique Title</th><th>ID</th><th>Use</th></tr>
<tr><td>Phishing</td><td>T1566</td><td>Phishing emails.</td></tr>
<tr><td>Phishing: Spearphishing Attachment</td><td>T1566.001</td><td>Attachments.</td></tr>
</table>
<table><caption>Table 13. Exfiltration</caption>
<tr><th>Technique Title</th><th>ID</th><th>Use</th></tr>
<tr><td>Exfiltration</td><td>TA0010</td><td>Exfiltrated data.</td></tr>
<tr><td>Phishing</td><td>T1566</td><td>Duplicate row.</td></tr>
</table>
<h2>Version History</h2>
<p>May 21, 2025: Initial version.</p>
<p>June 3, 2025: Added two domains.</p>
</body></html>
"""

SYNTHETIC_URL = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa99-001a"


@pytest.fixture
def synthetic_html() -> str:
    return SYNTHETIC_HTML


@pytest.fixture
def synthetic_url() -> str:
    return SYNTHETIC_URL


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES
