"""Reduce an HTML page to a flat list of sectioned text blocks.

This is the only place that touches HTML. Everything downstream works on
:class:`Block` values: a table (caption, header row, data rows) or a line of
text (paragraph or list item), each tagged with the nearest preceding H2.

Built on :mod:`html.parser` from the standard library. It is a tolerant
tag-stream reducer, not a DOM: nesting mistakes in the source degrade output
locally (a cell's text may pick up a stray word) rather than failing the page.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Optional

_WS = re.compile(r"\s+")
_SKIP = frozenset({"script", "style", "noscript", "template", "svg"})
_HEADINGS = frozenset({"h1", "h2", "h3", "h4"})
_LINE_TAGS = frozenset({"p", "li", "dd", "dt", "pre", "div"})


def _clean(text: str) -> str:
    return _WS.sub(" ", text).strip()


@dataclass
class Table:
    section: str
    caption: str = ""
    header: list[str] = field(default_factory=list)
    rows: list[list[str]] = field(default_factory=list)

    @property
    def container(self) -> str:
        return self.caption or "table"


@dataclass
class Line:
    section: str
    text: str
    tag: str  # "p" | "li" | ...

    @property
    def container(self) -> str:
        return "list" if self.tag == "li" else "paragraph"


Block = Table | Line


@dataclass
class CodeSpan:
    section: str
    text: str


@dataclass
class Page:
    title: str = ""
    blocks: list[Block] = field(default_factory=list)
    headings: list[tuple[str, str]] = field(default_factory=list)  # (level, text)
    code_spans: list[CodeSpan] = field(default_factory=list)       # every <code>…</code> on the page

    def tables(self, section: Optional[str] = None) -> list[Table]:
        return [b for b in self.blocks if isinstance(b, Table) and (section is None or b.section == section)]

    def lines(self, section: Optional[str] = None) -> list[Line]:
        return [b for b in self.blocks if isinstance(b, Line) and (section is None or b.section == section)]

    def text(self) -> str:
        """All visible text, newline-separated, for whole-page regex sweeps (CVEs)."""
        parts: list[str] = []
        for b in self.blocks:
            if isinstance(b, Line):
                parts.append(b.text)
            else:
                parts.append(b.caption)
                parts.append(" ".join(b.header))
                parts.extend(" ".join(r) for r in b.rows)
        return "\n".join(p for p in parts if p)


class _Reducer(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.page = Page()
        self._section = ""
        self._skip_depth = 0
        self._buf: list[str] = []          # text for the current heading/line
        self._line_tag: Optional[str] = None
        self._in_title = False
        self._h1_seen = False
        self._heading: Optional[str] = None
        # table state
        self._table: Optional[Table] = None
        self._row: Optional[list[str]] = None
        self._cell: Optional[list[str]] = None
        self._row_cells = 0
        self._row_th = 0
        self._code: Optional[list[str]] = None
        self._in_caption = False

    # -- helpers -----------------------------------------------------------

    def _flush_line(self) -> None:
        if self._line_tag is not None:
            text = _clean("".join(self._buf))
            if text:
                self.page.blocks.append(Line(self._section, text, self._line_tag))
        self._buf, self._line_tag = [], None

    # -- tag stream --------------------------------------------------------

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        if tag in _SKIP:
            self._skip_depth += 1
            return
        if self._skip_depth:
            return
        if tag == "code":
            self._code = []
        if tag == "title":
            self._in_title = True
        elif tag in _HEADINGS:
            self._flush_line()
            self._heading, self._buf = tag, []
        elif tag == "table":
            self._flush_line()
            self._table = Table(self._section)
        elif self._table is not None:
            if tag == "caption":
                self._in_caption, self._buf = True, []
            elif tag == "tr":
                self._row, self._row_cells, self._row_th = [], 0, 0
            elif tag in ("td", "th"):
                self._cell = []
                self._row_cells += 1
                self._row_th += tag == "th"
            elif tag == "br" and self._cell is not None:
                self._cell.append(" ")
        elif tag in _LINE_TAGS:
            self._flush_line()
            self._line_tag, self._buf = tag, []
        elif tag == "br" and self._line_tag is not None:
            self._buf.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if self._skip_depth:
            return
        if tag == "code" and self._code is not None:
            text = _clean("".join(self._code))
            if text:
                self.page.code_spans.append(CodeSpan(self._section, text))
            self._code = None
        if tag == "title":
            self._in_title = False
        elif tag in _HEADINGS and self._heading == tag:
            text = _clean("".join(self._buf))
            self.page.headings.append((tag, text))
            if tag == "h2":
                self._section = text
            if tag == "h1" and not self._h1_seen:
                # The H1 is the advisory title; <title> carries site chrome ("… | CISA").
                self.page.title, self._h1_seen = text, True
            self._heading, self._buf = None, []
        elif self._table is not None:
            if tag == "caption":
                self._table.caption = _clean("".join(self._buf))
                self._in_caption, self._buf = False, []
            elif tag in ("td", "th") and self._cell is not None and self._row is not None:
                self._row.append(_clean("".join(self._cell)))
                self._cell = None
            elif tag == "tr" and self._row is not None:
                # A header row is one made entirely of <th>. A row with one <th>
                # followed by <td> is a vertical key/value row ("MD5 | <hash>"),
                # which CISA uses for malware property tables; keep it as data.
                all_th = self._row_cells > 0 and self._row_th == self._row_cells
                if all_th and not self._table.header and not self._table.rows:
                    self._table.header = self._row
                elif any(self._row):
                    self._table.rows.append(self._row)
                self._row = None
            elif tag == "table":
                if self._table.header or self._table.rows:
                    self.page.blocks.append(self._table)
                self._table = None
        elif tag in _LINE_TAGS and self._line_tag == tag:
            self._flush_line()

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        if self._in_title and not self.page.title:
            self.page.title = _clean(data.split("|")[0])
        if self._code is not None:
            self._code.append(data)
        if self._heading is not None or self._in_caption:
            self._buf.append(data)
        elif self._table is not None:
            if self._cell is not None:
                self._cell.append(data)
        elif self._line_tag is not None:
            self._buf.append(data)
        elif _clean(data):
            # Bare text between block tags: treat as its own paragraph.
            self.page.blocks.append(Line(self._section, _clean(data), "p"))


def reduce_html(html: str) -> Page:
    """Parse ``html`` into a :class:`Page` of sectioned blocks."""
    r = _Reducer()
    r.feed(html)
    r.close()
    r._flush_line()
    return r.page
