"""Streaming XML reader for untrusted documents.

Entities, external references and internal DTD subsets are refused. Each direct
child of the root is delivered as soon as it closes, then released, so memory
follows the size of one host and not the size of the report.
"""
from __future__ import annotations

from collections.abc import Callable
from xml.etree.ElementTree import Element, TreeBuilder
from xml.parsers import expat

from ruxnetmap.core.errors import ImportRejected


class SafeXML:
    def __init__(self, on_child: Callable[[Element], None], *,
                 on_root: Callable[[str, dict[str, str]], None] | None = None,
                 max_bytes: int, max_depth: int = 32, max_nodes: int = 500_000,
                 max_text: int = 4 << 20):
        self.root_tag: str | None = None
        self.root: dict[str, str] = {}
        self._on_child, self._on_root = on_child, on_root
        self._max_bytes, self._max_depth = max_bytes, max_depth
        self._max_nodes, self._max_text = max_nodes, max_text
        self._bytes = self._depth = self._nodes = self._text = 0
        self._builder: TreeBuilder | None = None
        self.complete = False
        parser = expat.ParserCreate()
        parser.buffer_text = True
        parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
        parser.StartDoctypeDeclHandler = self._doctype
        parser.EntityDeclHandler = self._refuse
        parser.UnparsedEntityDeclHandler = self._refuse
        parser.ExternalEntityRefHandler = self._refuse
        parser.StartElementHandler = self._start
        parser.EndElementHandler = self._end
        parser.CharacterDataHandler = self._data
        self._parser = parser

    def feed(self, data: bytes) -> None:
        self._bytes += len(data)
        if self._bytes > self._max_bytes:
            raise ImportRejected("The XML document is larger than the accepted limit.")
        self._parse(data, False)

    def close(self) -> None:
        self._parse(b"", True)

    def _parse(self, data: bytes, final: bool) -> None:
        try:
            self._parser.Parse(data, final)
        except expat.ExpatError as exc:
            raise ImportRejected("Invalid XML at line {lineno}: {code}.",
                                 lineno=exc.lineno, code=expat.ErrorString(exc.code)) from exc

    def _doctype(self, name, system_id, public_id, has_internal_subset):
        if has_internal_subset:
            raise ImportRejected("XML documents with an internal DTD are refused.")

    def _refuse(self, *_):
        raise ImportRejected("XML entities are refused.")

    def _start(self, tag, attributes):
        self._depth += 1
        if self._depth > self._max_depth:
            raise ImportRejected("The XML document is nested too deeply.")
        if self._depth == 1:
            self.root_tag, self.root = tag, attributes
            if self._on_root:
                self._on_root(tag, attributes)
            return
        if self._depth == 2:
            self._builder, self._nodes, self._text = TreeBuilder(), 0, 0
        self._nodes += 1
        if self._nodes > self._max_nodes:
            raise ImportRejected("One XML element contains too many children.")
        assert self._builder is not None
        self._builder.start(tag, attributes)

    def _end(self, tag):
        self._depth -= 1
        if self._depth == 0:
            self.complete = True
            return
        assert self._builder is not None
        self._builder.end(tag)
        if self._depth == 1:
            element, self._builder = self._builder.close(), None
            self._on_child(element)

    def _data(self, text):
        if self._builder is None:
            return
        self._text += len(text)
        if self._text > self._max_text:
            raise ImportRejected("One XML element contains too much text.")
        self._builder.data(text)
