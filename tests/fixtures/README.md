# Fixtures

One directory per advisory, named by alert code:

```
AA25-141B/
  page.html      advisory page as served (do not reformat)
  sidecar.json   CISA's STIX 2.1 JSON sidecar, when published
  sidecar.xml    CISA's STIX XML sidecar, when published (unused in v0.x)
  expect.json    {"min_recall": 0.95, "max_extras": 5}
  SOURCE         fetch timestamp and the URLs fetched
```

Create one with `dstix fetch-fixture <advisory-url>` from a network cisa.gov
does not block (it returns 403 to datacenter egress). If the fetch is blocked,
save the page and the sidecar from a browser into the layout above and write
`SOURCE` by hand.

`expect.json` thresholds start permissive. After running
`dstix diff <ours> sidecar.json`, read the misses, fix what is a parser bug,
record what is a known gap in this README, and then tighten the numbers so
the suite catches regressions.

Planned set for v0.1 (SPEC §7): AA25-141B, AA24-249A, AA26-281A, one
`#StopRansomware` advisory with IPs/emails/URLs, one advisory with no sidecar.

Fetching: `python scripts/fetch_fixture_browser.py <CODE> ...` (Playwright +
Chromium). The stdlib fetcher (`dstix fetch-fixture`) gets `403` from cisa.gov's
Akamai filter on every network tried so far, including residential.

## Results, 2026-12-23 (Phase 2)

Indicator-pair recall/precision against CISA's own STIX JSON sidecar (SPEC §6).
"Core" excludes `file:name` pairs, which CISA emits inconsistently (AA24-249A
has a 79-row filename/hash table whose names never reached their sidecar) and
which are scored separately. Core misses are split into values absent from the
advisory HTML (sidecar-only; unreachable from the page) and values present in
the page that we did not emit.

| fixture | ours / CISA | core recall | core precision | core misses: absent / in page | core extras | file:name shared / miss / extra | all recall | all precision |
|---|---|---|---|---|---|---|---|---|
| AA24-249A | 134 / 208 | 0.819 | 0.986 | 46 / 2 | 3 | 4 / 5 / 81 | 0.807 | 0.725 |
| AA25-071A | 29 / 33 | 0.659 | 1.000 | 15 / 0 | 0 | 6 / 2 / 1 | 0.673 | 0.972 |
| AA25-141B | 129 / 125 | 0.956 | 1.000 | 6 / 0 | 0 | 0 / 2 / 0 | 0.942 | 1.000 |
| AA26-281A | 765 / 773 | 0.973 | 0.996 | 13 / 9 | 3 | 28 / 5 / 3 | 0.968 | 0.993 |
| AA26-293A | 19 / 19 | 0.864 | 1.000 | 3 / 0 | 0 | 0 / 0 / 0 | 0.864 | 1.000 |
| AA24-317A | CVE-only advisory, 50 CVEs, no sidecar | | | | | | | |

"Ours" counts indicators; a file group is one compound indicator, so AA24-249A
dropped from 220 single-hash indicators to 134 while covering more pairs.

History: AA25-141B was the development sample; the other five were held out and
first parsed after the extractor was written. Held-out first-run numbers before
any fix were AA24-249A 0.094, AA25-071A parse error, AA26-281A 0.909/0.966,
AA26-293A 0.864/0.826 (all-pairs recall/precision). Phase 1 end state:
0.792/0.986, 0.558/1.000, 0.935/0.996, 0.864/1.000.

Known gaps and deliberate non-matches:

- **In-page misses, AA26-281A (9):** `bbscan.py`, `sqlmap.py`, `back.pl` and six
  more script names that CISA's sidecar emits as `domain-name`. `.py` and `.pl`
  are real TLDs, but a bare two-label token on one of the ambiguous TLDs is a
  file name unless defanged (SPEC §5.2). We consider the sidecar wrong here.
- **In-page misses, AA24-249A (2):** `111.111.111.111` inside a `ping` command
  line and `81.17.24.130` inside a URL-encoded exploit payload. Both sit in
  multi-token `<code>` spans, which are treated as commands, not indicators.
- **Extras:** legitimate services the page lists in IOC context but CISA left out
  of the sidecar (`ngrok.com`, `mega.nz`), a URL prefix given as `<code>`
  (`http://cdn.discordapp.com/attachments/`), and three values from AA26-281A's
  tables that the sidecar simply lacks.
- **AA25-071A** is the Aug 2026 revision; its page links both the March 2025 and
  Aug 2026 sidecars and `sidecar.json` is the Aug 2026 one. 15 of its sidecar
  hashes are not on the page.
- **`file:name` extras (AA24-249A, 81):** Table 26 "Files Located in Discord
  Cluster 1" lists 79 filenames with two MD5s each. We emit one compound
  indicator per row; CISA's sidecar has the hashes but not the names. We
  consider the names correct and useful, and score `file:name` separately.
- **`file:name` misses:** CISA names we cannot reproduce from the page:
  `UNAVAILABLE`, a hash used as a name, `stage2.exe; Tbopbh.exe` (two files in
  one name), and names from vertical tables whose caption has no filename.
