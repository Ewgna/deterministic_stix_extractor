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

Known gaps:

- (none recorded yet)
