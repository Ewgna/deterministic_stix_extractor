# deterministic_stix_extractor — Specification

Status: draft v0.1, 2026-12-23. Everything in "Verified facts" was checked live
against cisa.gov, the OASIS STIX 2.1 OS spec, and stix2-validator 3.3.2 on the
date above. Re-verify before relying on a fact that is more than a few months old.

## 1. Purpose

Turn a public CISA / JCDC publication into a STIX 2.1 bundle of *candidate*
objects whose identifiers are stable across runs. Two runs over the same
advisory produce byte-identical bundles. A run over a revised advisory produces
a bundle that diffs cleanly against the previous one (same IDs for unchanged
indicators, new IDs only for new content).

"Candidate" is deliberate: the extractor does not claim analytic judgment. It
emits what the publication says, normalized, with provenance back to the
section and table it came from. Vetting is downstream.

Non-goals for v0.x:

- Parsing PDFs. HTML pages only.
- STIX 1.x sidecars (`.stix` XML from 2021–2022). Out of scope until `stix2-elevator`
  is wired in (Phase 3).
- Enrichment from any source other than the publication itself and the CISA KEV feed.

## 2. Verified facts about the input

### 2.1 Advisory pages

- URL shape: `https://www.cisa.gov/news-events/cybersecurity-advisories/aaYY-DDDL`
  (lowercase alert code in the path; e.g. `aa25-141b`).
- Metadata fields rendered as labeled text: `Release Date` (e.g. `May 21, 2025`)
  and `Alert Code` (e.g. `AA25-141B`).
- Section headings observed on AA25-141B, in order:
  `H1 title`, `H2 Summary`, `H2 Technical Details` (with H3 subsections),
  `H2 Indicators of Compromise`, `H2 MITRE ATT&CK Tactics and Techniques`,
  `H2 Mitigations`, `H2 Validate Security Controls`, `H2 Reporting`,
  `H2 Disclaimer`, `H2 Acknowledgements`, `H2 Version History`,
  then site chrome (`Tags`, `Please share your thoughts`, `Related Advisories`).
  Heading set varies by advisory; the parser keys on heading *text*, not position.
- Download links live in the page body as ordinary `<a href>` under
  `/sites/default/files/YYYY-MM/`. Observed sidecar filename variants:
  - `AA25-141B.stix_.xml` and `AA25-141B-<title-slug>.stix_.json` (2025)
  - `AA24-249A.stix_.xml` and `AA24-249A-<title-slug>.stix_.json` (2024)
  - `AA26-281A-stix.xml` and `AA26-281A-stix.json` (2026)
  - `AA22-321A.stix` (2022, STIX 1.x XML only)
  Sidecar discovery therefore matches on *href content* (`stix` substring and a
  `.json` / `.xml` / `.stix` suffix), never on a fixed filename pattern.
- IOC section rendering (AA25-141B):
  - Hash tables with headers like `Executables | Type`. The hash cell may carry a
    parenthetical annotation in the same cell: `4AFD…A55DB (LummaC2.exe from November 2023)`.
  - Hex case is inconsistent within one table (upper and lower).
  - The `Type` label can be wrong: `3B267FA5…871E5` is labeled `TLSH` but is 40 hex
    chars, and CISA's own STIX sidecar encodes it as `SHA-1`. **Algorithm is
    derived from the value's shape; the label is kept only as a note.**
  - Domains appear as a bare list of defanged lines (`Pinkipinevazzey[.]pw`),
    some with capitalized first letter. Domains are lowercased.
  - A `DLL Binaries | Type` table lists benign file names (`iphlpapi.dll`) that are
    *not* indicators. A table whose `Type` column is prose rather than a hash
    algorithm is an *artifact table*: its cells are classified by shape alone
    (so a hash or IP in one would still be caught) and file names are dropped.
- ATT&CK tables: headers `Technique Title | ID | Use`, one table per tactic,
  captioned `Table N. <Tactic>`. The `ID` column occasionally holds a tactic ID
  (`TA0010`) instead of a technique ID. Both forms are accepted.
- `Version History` holds dated lines (`May 21, 2025: Initial version.`). The
  latest date becomes `modified`; `Release Date` becomes `created`.

#### 2.1.1 Additional shapes verified on five held-out advisories (2026-12-23)

- **Revised advisories (AA25-071A, Aug 2026 template)** have no `Release Date`
  field. An "Advisory at a Glance" two-column table carries `Original Publication`
  and `Last Update`, with abbreviated months (`Aug. 18, 2026`). The page links
  both the original and the revised sidecars.
- **IOCs outside the IOC section (AA24-249A):** a malware-analysis appendix with
  vertical property tables (`<tr><th>MD5</th><td>hash</td></tr>`), a 79-row
  `Filename | MD5 (Reversed) | MD5 (Functional)` table, inline `(MD5: …)` in
  prose, and indicators in single-token `<code>` spans in bullet text. The IOC
  section itself is titled "Appendix B: Indicators of Compromise".
- **Typed tables (AA25-071A):** `IOC | Type | Description` with Type values like
  "IP Address & URL" and cells like `143.110.243[.]154 aka erp.ranasons[.]com`;
  `File | Hash (MD5, SHA1, or SHA 256) | Description` with "Redacted" as a hash cell.
- **Word-exported markup (AA26-281A):** every cell wrapped in nested
  `<div class="TableCellContent"><p>…&nbsp;</p></div>`; 515 IPs and 218 domains.
- **Sidecar quirks:** bare hostnames under `url:value`; `https://3proxy.ru` as
  `url:value` where the page's column is "Domain Name"; script names
  (`bbscan.py`) as `domain-name`; a bogus-TLD domain (`trust[.]feeee`).
- **Column headers seen:** Executables, DLL Binaries, Type, IOC, Description,
  File, Hash (MD5, SHA1, or SHA 256), IP Address, Domain Name, Filename,
  MD5 (Reversed), MD5 (Functional), Technique Title, ID, Use, Key, Value, Event,
  Victim Observation, Resources, Classes, Methods.

### 2.2 Ground-truth sidecar (AA25-141B JSON)

- `{"type":"bundle","id":"bundle--<uuid4>","objects":[…]}`, 556 objects, every
  object `spec_version: "2.1"`.
- Type counts: indicator 125, relationship 396, attack-pattern 14, malware 14,
  threat-actor 4, location 1, report 1, marking-definition 1. **No `identity`
  objects**, yet 537 objects carry `created_by_ref` and the single relationship
  `identity -> location` references one. Three identity IDs dangle. CISA's own
  bundle does not pass a strict reference check; it is a *recall* oracle for
  indicators, not a conformance oracle.
- Indicator shape: `pattern_type: "stix"`, uuid4 IDs, `created_by_ref`,
  `object_marking_refs`, no `name`, no `indicator_types`. Pattern forms seen:
  - `[file:hashes.'SHA-256' = '…']`, `[file:hashes.'SHA-1' = '…']`, `[file:hashes.MD5 = '…']`
  - `[domain-name:value = 'example.tld']`
  - Compound: `[(file:hashes.'SHA-1' = '…' OR file:hashes.'SHA-256' = '…' OR file:hashes.MD5 = '…' OR file:hashes.SSDEEP = '…') AND file:name = '….msi']`
  Hash hex in patterns is uppercase even where the HTML is lowercase.
- The marking is an **ACS property-extension marking-definition**
  (`extension-definition--3a65884d-005a-4290-8335-cb2d778a83ce`, `control_set.classification: "U"`,
  `formal_determination: [..., "PUBREL"]`), not a TLP marking.
- `attack-pattern` objects are CISA-platform copies with their own uuid4 IDs; the
  canonical ATT&CK STIX ID appears inside `aliases` alongside strings like `T1106`.
- `threat-actor` includes actors unrelated to the advisory's subject (a Sandworm
  alias set appears in a LummaC2 infostealer advisory). `malware` names mix
  conventions (`win.lumma`, `RedLine Stealer`).
- Relationships: `indicates: indicator -> malware` (256), `indicates: indicator -> threat-actor` (139).

Consequence: **ground-truth comparison is restricted to the indicator pattern
set.** Every other object type in the sidecar is platform state, not advisory
content.

### 2.3 Network

- cisa.gov is fronted by Akamai's bot filter and returns `403 Access Denied` to
  urllib and curl from both a datacenter proxy and a residential (Starlink)
  connection, with browser-like headers; only the KEV feed answered 200. A real
  Chromium gets through. Fixtures are fetched with
  `scripts/fetch_fixture_browser.py` (Playwright). `load_html` also accepts a
  saved file.
- KEV JSON: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
  (mirrored at `github.com/cisagov/kev-data`). Optional CVE enrichment only.

### 2.4 Spec and tooling

- STIX 2.1 §2.9: SDOs, SROs and meta-objects **SHOULD** use UUIDv4; SCOs
  **SHOULD** use UUIDv5 under namespace `00abedb4-aa42-466c-9c01-fed23315a9b7`.
  Deterministic SDO IDs are therefore a SHOULD deviation, not a MUST violation.
- `hash-algorithm-ov`: `MD5, SHA-1, SHA-256, SHA-512, SHA3-256, SHA3-512, SSDEEP, TLSH`.
- `pattern-type-ov`: `stix, pcre, sigma, snort, suricata, yara`.
- `indicator-type-ov`: `anomalous-activity, anonymization, benign, compromised, malicious-activity, attribution, unknown`.
- `stix2-validator` 3.3.2 (`pip install stix2-validator`, CLI `stix2_validator`):
  - check `103` (uuid-check) warns on UUIDv5 SDO IDs; `--strict` turns it into a failure.
  - check `302` warns on an `external_references` entry that has a `url` but no
    `hashes`; our references point at live advisory pages, so a hash would be
    wrong by design.
  - check `303` requires both `name` and `description` on indicators under `--strict`.
  - **Gate: `stix2_validator --strict --disable 103,302 <bundle.json>` must exit 0.**
    The list is `dstix.emit.VALIDATOR_DISABLED_CHECKS`; the CLI and tests read it from there.

## 3. Architecture

```
dstix/
  ids.py        deterministic identifier derivation (SDO uuid5 under project namespace,
                SCO uuid5 under the spec namespace)
  refang.py     defang -> plain text normalization
  classify.py   observable classification by shape (hash algo, ip, domain, url, email, cve)
  model.py      Candidate dataclass: kind, value, algorithm, note, provenance
  fetch.py      page/sidecar retrieval and sidecar link discovery
  parse/
    blocks.py   HTML -> sectioned Table/Line blocks (the only code that touches HTML)
    cisa_csa.py blocks -> ParseResult (meta, candidates, CVEs, ATT&CK ids); CISA-specific
  emit.py       Candidate -> STIX 2.1 dicts; bundle assembly; canonical serialization
  diff.py       bundle-vs-ground-truth indicator comparison
  cli.py        extract / diff / validate / fetch-fixture
```

Runtime dependencies: **stdlib only.** Dev dependencies: `pytest`, `stix2-validator`.
Rationale: the emitter is hand-rolled by choice; the validator is the spec oracle
that makes that choice safe. If a consumer rejects a bundle the validator passed,
that is a validator bug to report upstream, not a reason to hand-roll harder.

## 4. Determinism rules

1. **Project namespace.** `NAMESPACE = uuid5(NAMESPACE_URL, "https://github.com/Ewgna/deterministic_stix_extractor")`.
   Overridable with `--namespace <urn>` for consumers who want their own ID space.
   Changing the namespace changes every SDO ID; it is a one-way door per deployment.
2. **SDO/SRO IDs** are `uuid5(NAMESPACE, "<type>|<canonical-key>")` where the
   canonical key is:
   - `indicator`: `<alert code>|<normalized STIX pattern>` (see §5) under the
     default `--id-scope advisory`; `<normalized STIX pattern>` alone under
     `--id-scope global`. See §4.2 for the trade-off.
   - `report`: the alert code (`AA25-141B`)
   - `vulnerability`: `<alert code>|<CVE ID uppercase>` (advisory scope) or `<CVE ID uppercase>` (global scope)
   - `attack-pattern`: the ATT&CK external ID (`T1566.001`, `TA0010`); shared across
     advisories on purpose, since the object describes the technique, not the sighting
   - `relationship`: `<relationship_type>|<source_id>|<target_id>`
   - `marking-definition`: not emitted; see §5.5
3. **SCO IDs** follow the spec: `uuid5(SCO_NAMESPACE, canonical_json(id_contributing_properties))`,
   where `canonical_json` is `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
   Contributing properties per type are the spec's defaults (`domain-name: value`,
   `ipv4-addr: value`, `url: value`, `email-addr: value`, `file: hashes, name, extensions, parent_directory_ref`).
4. **Timestamps** come from the advisory, never from the wall clock:
   `created` = Release Date at `00:00:00.000Z`; `modified` = latest Version History
   date at `00:00:00.000Z` (equal to `created` on an initial version);
   `valid_from` = `created`. Bundle `id` = `uuid5(NAMESPACE, "bundle|<alert code>|<modified>")`.
5. **Ordering.** `objects` sorted by `(type, id)`. Keys within each object sorted.
   Serialization is `json.dumps(bundle, sort_keys=True, indent=2, ensure_ascii=False) + "\n"`.
6. **No wall-clock, no randomness, no environment** anywhere in the emit path.
   A test asserts two runs over the same fixture are byte-identical.

### 4.2 ID scope

Two valid models, selected with `--id-scope`:

| scope | key | one value in two advisories | provenance lives in | built for |
|---|---|---|---|---|
| `advisory` (default) | `alert_code\|pattern` | two indicators | the indicator's own `external_references` | scripts: every object is self-contained, group on `pattern` to dedupe |
| `global` | `pattern` | one indicator | `report.object_refs` of each advisory's report | TIPs (OpenCTI, MISP): idiomatic STIX, indicators are global facts, reports are containers |

CISA's own sidecars use the global model: indicator `created` dates predate the
advisory by months and the IDs are reused across publications, because CISA has
a persistent platform that remembers first-seen. Without state, global scope
means a later advisory's `created`/`modified`/`external_references` overwrite
the earlier one's on ingest; that is the cost, and the report objects are the
compensating record. Advisory scope avoids it at the price of being non-idiomatic.

The diff (§6) compares patterns, not IDs, so scope does not affect recall.

## 5. Normalization and emission rules

### 5.1 Refang

Applied to every text node before classification. Table (case-insensitive):

| defanged            | plain |
|---------------------|-------|
| `[.]` `(.)` `{.}` `\.` | `.` |
| `hxxp://` `hxxps://` `h**p://` `h[tt]p://` | `http://` / `https://` |
| `[:]//` `(:)//`     | `://` |
| `[@]` `(@)` `[at]`  | `@`  |
| `[dot]` `(dot)`     | `.`  |
| `fxp://`            | `ftp://` |

Refang never changes case. Lowercasing is done per kind (domains, emails, URL
scheme and host) in `classify`, not in `refang`.

### 5.2 Classification by shape

Evaluated in this order; first match wins:

1. CVE: `CVE-\d{4}-\d{4,}` (case-insensitive, emitted uppercase)
2. Hash by length over `[0-9a-fA-F]+`: 32 → `MD5`, 40 → `SHA-1`, 64 → `SHA-256`,
   128 → `SHA-512`. `SHA3-256` / `SHA3-512` are length-ambiguous with SHA-256 / SHA-512
   and are only assigned when the table label says SHA3.
3. TLSH: `T1[0-9a-fA-F]{70}` or bare `[0-9a-fA-F]{70}`
4. SSDEEP: `\d+:[A-Za-z0-9/+]+:[A-Za-z0-9/+]+`
5. IPv4 / IPv6 / CIDR via `ipaddress` (CIDR emitted as the network string)
6. Email: local `@` domain where domain passes the domain test
7. URL: has a scheme from `{http, https, ftp}` and a host that passes the domain or IP test
8. Domain: labels of `[a-z0-9-]` (a leading `_` allowed, for `_msdcs.…`), at
   least one dot, no label starting or ending with `-`, and the TLD present in
   the vendored IANA root-zone list (`dstix/data/tlds.py`, regenerated by
   `scripts/update_tlds.py`). TLDs that double as common file extensions
   (`am md mov ms pl pm ps py rs sh so zip`) are accepted only when the token was
   defanged or has three or more labels. A defanged token with hostname structure
   is accepted even when its TLD is unknown (`trust[.]feeee`).
9. Otherwise: unclassified; retained in the candidate list with `kind = "text"`
   for the diff report, never emitted.

Hash hex is canonicalized to **lowercase** in emitted patterns. The diff compares
case-insensitively, so CISA's uppercase sidecar hex still matches.

When a table label disagrees with the shape (the TLSH-labeled SHA-1 case), shape
wins, the label is recorded in the indicator `description`, and a warning is
logged with the table caption and row.

### 5.3 Indicator emission

One indicator per observable value, plus one compound indicator per **file
group**. A file group is a table row with a filename column and one or more
hash cells, or a vertical property table (`MD5 | <hash>` rows) whose caption
names the file; a row with two or more hashes and no name is also a group.
Hashes covered by a group are not emitted again as singles. Pattern shape
matches CISA's sidecars:

```
[(file:hashes.'MD5' = '…' OR file:hashes.'SHA-256' = '…') AND file:name = 'ksubdomain']
[file:hashes.'MD5' = '…' AND file:name = 'j.exe']
[file:hashes.'MD5' = '…' OR file:hashes.'MD5' = '…']        (two hashes, no name)
```

Hashes are in a fixed algorithm order (MD5, SHA-1, SHA-256, SHA-512, SHA3-256,
SHA3-512, SSDEEP, TLSH) then by hex, so the pattern, and therefore the ID, is
stable. File names without hashes are never emitted.

```json
{
  "type": "indicator",
  "spec_version": "2.1",
  "id": "indicator--<uuid5>",
  "created": "<release date>T00:00:00.000Z",
  "modified": "<latest version date>T00:00:00.000Z",
  "name": "<kind>: <value>",
  "description": "From <ALERT CODE>, section '<H2 text>', <table caption or 'list'>. <annotation if any> <label note if any>",
  "indicator_types": ["malicious-activity"],
  "pattern": "[domain-name:value = 'example.tld']",
  "pattern_type": "stix",
  "pattern_version": "2.1",
  "valid_from": "<created>",
  "external_references": [{"source_name": "cisa", "external_id": "AA25-141B", "url": "<advisory url>"}]
}
```

Pattern templates by kind:

| kind       | pattern |
|------------|---------|
| hash       | `[file:hashes.'<ALGO>' = '<hex>']` (`MD5` unquoted per CISA convention is also valid; we always quote for uniformity) |
| domain     | `[domain-name:value = '<domain>']` |
| ipv4       | `[ipv4-addr:value = '<ip or cidr>']` |
| ipv6       | `[ipv6-addr:value = '<ip or cidr>']` |
| url        | `[url:value = '<url>']` |
| email      | `[email-addr:value = '<addr>']` |

String constants in patterns escape `\` as `\\` and `'` as `\'`.

### 5.4 Other objects

- `report`: one per advisory. `name` = `<ALERT CODE> <title>`, `published` =
  created, `report_types: ["threat-report"]`, `object_refs` = every other
  emitted object, sorted.
- `vulnerability`: one per distinct CVE mentioned anywhere in the body,
  `external_references: [{"source_name": "cve", "external_id": "CVE-…", "url": …}]`.
  `--kev [PATH_OR_URL]` loads the CISA KEV catalog (live feed by default) and,
  for CVEs in it, appends a `cisa-kev` reference (no `external_id`: the
  validator treats any `CVE-…` external_id as a CVE reference and requires
  `source_name: cve`) and "In CISA KEV since <dateAdded>; remediation due
  <dueDate>; known ransomware campaign use." to the description.
- `attack-pattern`: one per distinct ATT&CK ID in tables with an `ID` column.
  Without `--attack`: a stub with `name` = the row's technique title (else the
  ID) and `external_references: [{"source_name": "mitre-attack", "external_id": "T…", "url": "https://attack.mitre.org/techniques/T1566/001/"}]`
  (tactics use `/tactics/TA0010/`), keyed globally on the external ID regardless
  of `--id-scope`. With `--attack [CACHE_DIR]`: the **canonical ATT&CK object,
  verbatim** (same `id`, `created`, `modified` and `x_mitre_*` content as the
  dataset) so a TIP that already holds ATT&CK merges rather than duplicates;
  tactic IDs become `x-mitre-tactic` objects and get no `uses` edge; MITRE's
  identity and statement marking ride along; revoked IDs follow `revoked-by` to
  their replacement and deprecated IDs are reported, both as warnings.
  - Dataset: `github.com/mitre-attack/attack-stix-data` (STIX 2.1; a release is
    ~45 MB / 22,000+ objects). `scripts/update_attack.py 17.1 latest` downloads
    releases and writes slim indexes (`enterprise-attack-<ver>.index.json`,
    ~3.5 MB: techniques, tactics, support objects, revoked-by map) to
    `~/.cache/dstix/attack/`. Nothing is fetched implicitly.
  - Domains: `--domain enterprise|ics|mobile|all` on the update script caches
    the other collections. ICS ids are a disjoint block (`T0800`-`T0899`,
    `TA0100`-`TA0111`) and route to the ICS index by range. Enterprise and
    Mobile share one technique number sequence (Mobile is `T1398`-`T1670`
    interleaved with Enterprise), so any non-ICS id is looked up in Enterprise
    first and in Mobile only when Enterprise lacks it and a Mobile release is
    cached. Verified against all 1,116 ids of the three v17.1 releases.
  - Version pinning: advisories state the framework version they mapped against
    ("…Matrix for Enterprise framework, version 17", or `/versions/v17/` in
    their ATT&CK links). The matching cached release is used (`17` → newest
    cached `17.x`), else the newest cached release with a warning. Technique IDs
    are revoked and merged between releases (132 of 823 in v17.1 are revoked),
    so resolving against the declared version yields the object the advisory meant.
  - Validation: ATT&CK's `x_mitre_*` properties and `x-mitre-tactic` type predate
    the 2.1 extension mechanism and trip validator check 401. Stripping them
    would publish a conflicting version of MITRE's object under the same
    `modified`, so with ATT&CK objects present the gate is
    `--strict --disable 103,302,401` (`dstix validate --attack`).
- **Subject** (`malware` or `threat-actor`): at most one per advisory, derived
  from the title by fixed patterns in `dstix/subject.py`:
  `#StopRansomware: <Name> Ransomware` → malware, `malware_types: ["ransomware"]`;
  `<Name> (Malware|Ransomware|Stealer|Backdoor|…)` → malware; a leading noun
  phrase ending in "Actors" (`Russian Military Cyber Actors Target …`) →
  threat-actor, unless the phrase is generic ("Threat Actors"). Titles that name
  nothing ("2023 Top Routinely Exploited Vulnerabilities") get no subject. The
  object's description says it was derived from the title.
- `relationship` (SROs), only when a subject exists, all advisory-level:
  `indicator indicates subject` for every indicator; `subject uses
  attack-pattern` for every attack-pattern; `malware exploits vulnerability` or
  `threat-actor targets vulnerability` for every CVE. This is the granularity of
  CISA's own sidecars (every indicator in a LummaC2 advisory `indicates`
  LummaC2). Each SRO's `description` says "Advisory-level attribution" so a
  consumer knows it is coarse. Per-indicator attribution (this IP is C2 for this
  stage) is not an extraction problem and is not attempted.
- Custom properties use the `x_dstix_` prefix and are off by default
  (`--extensions` enables them). Default output has no custom properties so that
  `--strict` passes without exceptions.

### 5.5 Markings

CISA's ACS marking is not reproduced: it is CISA's statement about CISA's
object, not ours. Default output carries no `object_marking_refs`. `--tlp clear`
adds the TLP:CLEAR marking-definition from the OASIS CTI TC's TLP 2.0 extension
(`marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487`, property extension
`extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d`, `tlp_2_0: "clear"`,
`created: 2022-10-01T00:00:00.000Z`; verified against
`cti-stix-common-objects/extension-definition-specifications/tlp-2.0/examples/tlp-clear.json`)
and references it from every object. STIX 2.1 §7.2.1.4 itself only predefines
TLP 1.0 (WHITE/GREEN/AMBER/RED); TLP:WHITE is deprecated by FIRST and not used.

## 6. Ground-truth diff

Input: our bundle and the CISA sidecar JSON for the same advisory.

1. Collect every `indicator.pattern` from both.
2. Reduce each pattern to a **comparison set**: the set of `(object-path, value)`
   pairs found in it, e.g. `{("file:hashes.SHA-256", "ca47…468b"), ("file:name", "x.msi")}`.
   Hash hex lowercased; hash path quoting normalized (`hashes.'SHA-1'` and
   `hashes.SHA-1` compare equal); domains lowercased.
3. Flatten both sides to the union of their pairs.
4. Report: pairs only in ground truth (**misses**), pairs only in ours
   (**extras**), recall and precision over pairs. Group misses by object path so
   a systematic failure (e.g. every SSDEEP) is one line, not forty.
5. Per-fixture thresholds live in `tests/fixtures/<code>/expect.json`
   (`{"min_recall": 0.95, "max_extras": 5}`) and are enforced by `pytest`.

Extras are expected: CISA's sidecar often omits values the HTML lists
(`file:name` for benign DLLs is an example of something we must *not* emit; a
domain CISA forgot is an example of something we should). The threshold is a
regression guard, not a correctness proof.

## 7. Fixtures

```
tests/fixtures/<ALERTCODE>/
  page.html        saved advisory HTML (as served; no reformatting)
  sidecar.json     CISA STIX 2.1 JSON sidecar, if one exists
  sidecar.xml      CISA STIX XML sidecar, if one exists (unused in v0.x)
  expect.json      diff thresholds + hand-checked counts
  SOURCE           the URLs and the UTC fetch timestamp
```

Fixture selection for v0.1 (spans the observed shapes):

- `AA25-141B` LummaC2: hash tables with annotations, defanged domain list, mislabeled algo, ATT&CK tables.
- `AA24-249A` Russian military (GRU 29155): different year's filename convention, IPs and URLs expected.
- `AA26-281A`: `-stix.json` naming; most recent template.
- One `#StopRansomware` advisory with IPs, emails and URLs (pick when fetching).
- One advisory with **no** sidecar, to exercise the no-ground-truth path.

`scripts/fetch_fixture.py <advisory-url> [--out tests/fixtures]` fetches the
page, discovers sidecars, and writes the directory. Run it from a normal network
(see §2.3). It never rewrites an existing fixture without `--force`.

## 8. CLI

```
dstix extract  <url-or-html-path> [--out bundle.json] [--namespace URN]
               [--id-scope advisory|global] [--tlp clear] [--kev [PATH_OR_URL]]
               [--attack [CACHE_DIR]] [--extensions]
dstix diff     <ours.json> <ground-truth.json> [--json]
dstix validate <bundle.json> [--attack] # stix2_validator --strict --disable 103,302 (+401 with --attack)
dstix fetch-fixture <url> [--out DIR]   # same as scripts/fetch_fixture.py
```

Exit codes: 0 ok, 1 usage, 2 validation failed, 3 fetch failed, 4 parse produced zero candidates.

## 9. Test plan

- Unit: `ids` (stable across processes, namespace override changes IDs, SCO IDs
  match the spec's worked example), `refang` (full table, idempotent, case
  preserved), `classify` (every shape, the TLSH/SHA-1 conflict, benign file
  extensions rejected as domains, IPv6, CIDR), `emit` (patterns escape quotes,
  key order, byte-identical double run), `fetch.discover_sidecars` (all four
  observed filename variants, no false positives on PDF links).
- Conformance: every fixture's emitted bundle passes
  `stix2_validator --strict --disable 103,302` (run via the library API in pytest,
  skipped with a clear message when the package is absent).
- Recall: every fixture with a sidecar meets its `expect.json` thresholds.
- Determinism: extraction of each fixture twice yields identical bytes.

## 10. Phases

- **Phase 1 (v0.1, done):** fetch, CSA parser, indicators + report + vulnerabilities,
  validator gate, diff, six fixtures (five held out), CI.
- **Phase 2 (v0.2, done):** file groups with compound patterns, attack-pattern,
  title-derived subject, advisory-level relationships, `--tlp`, `--kev`,
  `--id-scope`.
- **Phase 2b (done):** `--attack`: canonical ATT&CK objects from a cached,
  version-pinned release.
- **Phase 3:** STIX 1.x sidecars via `stix2-elevator`; ICS advisories and
  pre-2023 templates as new fixture rounds; caption-scoped attribution for
  multi-family advisories.

## 11. Open questions

1. (Resolved in Phase 2) Compound file patterns are synthesized from
   filename+hash rows and from captioned vertical property tables; see §5.3.
2. `created`/`modified` at midnight UTC loses CISA's actual publication time. The
   sidecar's `report.published` has the real timestamp; use it when a sidecar is
   present? (Leaning no: output must not depend on whether a sidecar exists.)
3. (Resolved 2026-12-23) Indicator IDs were pattern-only, which made the same
   domain in two advisories one object with the later advisory's provenance
   winning. Now keyed on `alert_code|pattern`; the intended consumers are
   scripts, which group on `pattern` when they want cross-advisory dedupe.
4. Namespace governance: a single project namespace means two deployments emit
   colliding IDs for the same advisory, which is the point, but also means a
   consumer cannot tell which deployment produced an object. `created_by_ref`
   with a per-deployment `identity` would solve it at the cost of one more
   object. Decide before v0.2.
