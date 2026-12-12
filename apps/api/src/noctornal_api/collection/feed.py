"""Parsing an RSS or Atom body into items: charset, prolog refusals and the item cap."""
from __future__ import annotations

import re

from noctornal_api.collection.contract import (
    Item,
)
from noctornal_api.pinned_http import (
    CollectionError,
)

#: A feed is attacker-adjacent by definition: it is a document written by
#: the people under investigation.
_FEED_DECLARATION_REFUSAL = (
    "refusing a feed containing a DOCTYPE or ENTITY declaration: a "
    "feed has no legitimate need for one, and an XXE here is a "
    "file-read primitive on the host holding every persona "
    "credential")

#: What `parse_rss` reads of a feed's own claim about its encoding: the
#: XML declaration of a feed whose first bytes are ASCII-compatible.
_XML_DECLARED_ENCODING = re.compile(
    rb"""^[ \t\r\n]*<\?xml[^>]{0,200}?\sencoding\s*=\s*["']"""
    rb"""([A-Za-z][A-Za-z0-9._-]{0,40})["']""")

#: The encodings a feed may declare, by name with `-` and `_` removed and the case folded, mapped to
#: the codec that reads it. The declared name never goes to Python's whole codec registry, because
#: the feed is written by the people under investigation: `punycode` decodes in quadratic time (a 1
#: MB body holds parse_rss for two minutes, a 16 MiB one for hours, in-process with no bound), and
#: `utf-7` and `unicode_escape` turn ASCII into markup. The list is the encodings expat reads (four,
#: plus the ASCII-compatible single-byte ones) narrowed to what feeds are served in; the DOS and Mac
#: code pages are left out, add one on a real need. The multi-byte East Asian codecs are not read: a
#: feed that declares one is refused, and says so, every poll. Every codec in it is a table lookup
#: or a fixed-width unit, linear in the body (test_review46_rss_codecs pins that).
_FEED_CODECS: dict[str, str] = {
    "utf8": "utf-8",
    "utf16": "utf-16", "utf16le": "utf-16-le", "utf16be": "utf-16-be",
    "utf32": "utf-32", "utf32le": "utf-32-le", "utf32be": "utf-32-be",
    "ascii": "ascii", "usascii": "ascii",
    "latin1": "latin-1", "l1": "latin-1",
    "koi8r": "koi8-r", "koi8u": "koi8-u",
    # ISO 8859 parts 1 to 11 and 13 to 16; there is no part 12.
    **{f"iso8859{n}": f"iso8859-{n}" for n in (*range(1, 12), *range(13, 17))},
    # The Windows code pages 1250 to 1258, under either name.
    **{f"windows{n}": f"cp{n}" for n in range(1250, 1259)},
    **{f"cp{n}": f"cp{n}" for n in range(1250, 1259)},
}

#: Whitespace between the parts of a prolog.
_PROLOG_SPACE = re.compile(r"[ \t\r\n]*")

#: A feed's prolog is a declaration and, at most, a few comments. More than
#: this many comments and processing instructions before the root element is
#: refused, which bounds the scan's loop whatever a hostile feed does.
_MAX_PROLOG_ITEMS = 10_000


def _feed_text(body: bytes) -> str:
    """The feed as one text, decoded here and nowhere else.

    A defence and a parser that read the document two ways are a defence with a bypass: a feed
    served as UTF-16 spells `<!DOCTYPE` with a NUL between letters, so a scan of the raw bytes finds
    nothing and the parser expands the DTD. So the encoding is chosen once, by XML 1.0 appendix F (a
    byte-order mark, else the first four bytes, else the declaration, else UTF-8), the DOCTYPE scan
    runs over the decoded text, and that same text is what is parsed. Anything that does not decode
    strictly is refused, as is an EBCDIC feed, whose declaration this does not try to read. A
    declared name is read only if it is in `_FEED_CODECS`; any other is refused before it is looked
    up (`punycode` is quadratic)."""
    head = body[:4]
    if head in (b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff"):
        codec = "utf-32"
    elif head == b"\x00\x00\x00<":
        codec = "utf-32-be"
    elif head == b"<\x00\x00\x00":
        codec = "utf-32-le"
    elif head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        codec = "utf-16"
    elif head == b"\x00<\x00?":
        codec = "utf-16-be"
    elif head == b"<\x00?\x00":
        codec = "utf-16-le"
    elif head[:3] == b"\xef\xbb\xbf":
        codec = "utf-8-sig"
    elif head == b"\x4c\x6f\xa7\x94":
        raise CollectionError("feed did not parse: an EBCDIC feed is not read")
    else:
        declared = _XML_DECLARED_ENCODING.match(body[:300])
        codec = "utf-8"
        if declared:
            label = declared.group(1).decode("ascii")
            codec = _FEED_CODECS.get(label.lower().replace("-", "").replace("_", ""))
            if codec is None:
                # Refused before any lookup or decode. The label is at most 41 characters of
                # letters, digits, dot, hyphen and underscore, so it is safe to name.
                raise CollectionError(
                    f"feed did not parse: it declares the encoding {label!r}, "
                    f"which is not one a feed may use")
    try:
        text = body.decode(codec)
    except Exception as exc:  # noqa: BLE001 - an undecodable feed is not a crash
        raise CollectionError(f"feed did not parse: {type(exc).__name__}") from exc
    # A NUL is not an XML character. UTF-16 or UTF-32 with no byte-order mark that does not open
    # with `<?` falls to UTF-8 above and keeps its NULs: the scan below then reads no declaration,
    # and the parser, given the same text, re-detects the wide encoding and expands the DTD it never
    # saw. Refused here, for any codec.
    if "\x00" in text:
        raise CollectionError(
            "feed did not parse: it holds a NUL, which is no XML character "
            "(a UTF-16 or UTF-32 feed needs a byte-order mark or an XML "
            "declaration)")
    # The parser is given this text, so what it is given has no mark the
    # scan below has not looked past.
    return text.lstrip("\ufeff")


def _refuse_prolog_declarations(text: str) -> None:
    """Refuse a feed whose prolog carries a DOCTYPE or any other `<!` declaration.

    The prolog is walked token by token: whitespace, a processing instruction (`<?` to `?>`) and a
    comment (`<!--` to `-->`) are stepped over whole, and the first `<!` that is not a comment is a
    declaration. The walk ends at the first other `<`, the root element. Comments must be stepped
    over whole: ending the prolog at the first `<` followed by a name character, comments included,
    would let `<!-- <x -->`, or a comment over a mebibyte (the scan's cap), end it early and hide a
    DOCTYPE after it."""
    index = _PROLOG_SPACE.match(text).end()
    for _ in range(_MAX_PROLOG_ITEMS):
        if text.startswith("<?", index):
            found, width = text.find("?>", index + 2), 2
        elif text.startswith("<!--", index):
            found, width = text.find("-->", index + 4), 3
        elif text.startswith("<!", index):
            raise CollectionError(_FEED_DECLARATION_REFUSAL)
        else:
            return
        if found < 0:
            return  # unterminated: the parser refuses it, nothing here is a DTD
        index = _PROLOG_SPACE.match(text, found + width).end()
    raise CollectionError(
        "refusing a feed with more than 10,000 comments or processing "
        "instructions before its first element")


def parse_rss(body: bytes) -> list[Item]:
    """Minimal RSS/Atom parsing that refuses a DOCTYPE.

    A feed has no legitimate need for a DOCTYPE or an internal entity. The
    prolog is walked first and any declaration is refused, and the tree is
    then built with `defusedxml` (`forbid_dtd` and `forbid_entities`), so a
    construct the walk missed is still not expanded. The two layers together
    close XXE and billion-laughs on a feed you did not write, which would
    otherwise be a file-read primitive on the collector, the host holding
    every persona credential.
    """
    return read_feed(body)[0]


#: The most items one poll of a feed reads. A feed is a window of the newest few dozen; a 16 MiB one
#: of bare items is some 600,000 documents in one transaction, every poll. A forum page is held to
#: forum_parse.MAX_POSTS the same way.
MAX_FEED_ITEMS = 500


def read_feed(body: bytes) -> tuple[list[Item], int, int]:
    """`parse_rss`, with what it did not keep counted, so the run can say so (invariant 12):
    `(items, items with nothing to tell them apart, items past MAX_FEED_ITEMS)`."""
    from defusedxml.ElementTree import fromstring as _fromstring

    # The prolog is the only place a DTD may legally appear, so it is what is walked, over the
    # decoded text the parser is then given. defusedxml is the second layer:
    # a declaration the walk missed still does not expand.
    text = _feed_text(body)
    _refuse_prolog_declarations(text)

    try:
        root = _fromstring(text, forbid_dtd=True, forbid_entities=True)
    except Exception as exc:  # noqa: BLE001 - a broken feed is not a crash
        raise CollectionError(f"feed did not parse: {type(exc).__name__}") from exc

    items: list[Item] = []
    no_id = over_cap = 0
    for element in root.iter():
        tag = element.tag.rsplit("}", 1)[-1].lower()
        if tag not in {"item", "entry"}:
            continue
        if len(items) >= MAX_FEED_ITEMS:
            over_cap += 1
            continue
        fields: dict[str, str] = {}
        for child in element:
            name = child.tag.rsplit("}", 1)[-1].lower()
            if name == "link" and not (child.text or "").strip():
                fields["link"] = child.attrib.get("href", "")
            else:
                fields[name] = (child.text or "").strip()
        external = (fields.get("guid") or fields.get("id")
                    or fields.get("link") or fields.get("title") or "")
        if not external:
            no_id += 1
            continue
        items.append(Item(
            external_id=external,
            url=fields.get("link"),
            title=fields.get("title"),
            body=fields.get("description") or fields.get("summary")
            or fields.get("content") or "",
            author_handle=fields.get("author") or fields.get("creator"),
            raw=fields,
        ))
    return items, no_id, over_cap
