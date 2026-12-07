"""A bounded reader for the block-style YAML that detection rules are written in.

It exists so a command can read YAML when PyYAML is not installed. It covers block mappings
and sequences, sequences of mappings, plain, quoted and block scalars, single-line flow
collections and comments. Anchors, aliases, tags, multi-line flow collections and tab
indentation are refused with ValueError instead of being guessed. Scalars resolve as in
YAML 1.1 so the result matches PyYAML's safe loader, except that dates stay text.
"""
import re

MAX_DEPTH = 48
DOCUMENT_START = re.compile(r"^---(?:\s+(?P<rest>\S.*))?\s*$")
KEY = re.compile(r"""^(?P<key>'(?:[^']|'')*'|"(?:[^"\\]|\\.)*"|[^\s'"#\[\]{},&*!|>%@`-][^#]*?|-[^\s#][^#]*?)\s*:(?:\s+(?P<rest>.*))?$""")
BLOCK_HEADER = re.compile(r"^([|>])(?:([+-])([1-9])?|([1-9])([+-])?)?\s*(?:#.*)?$")
INT = re.compile(r"^[-+]?(?:0|[1-9][0-9_]*)$")
OCTAL = re.compile(r"^[-+]?0[0-7_]+$")
HEX = re.compile(r"^[-+]?0x[0-9a-fA-F_]+$")
BINARY = re.compile(r"^[-+]?0b[01_]+$")
FLOAT = re.compile(r"^[-+]?(?:[0-9][0-9_]*\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?)$")
SEXAGESIMAL = re.compile(r"^[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+$")
TRUE = frozenset({"yes", "Yes", "YES", "true", "True", "TRUE", "on", "On", "ON"})
FALSE = frozenset({"no", "No", "NO", "false", "False", "FALSE", "off", "Off", "OFF"})
NULL = frozenset({"", "~", "null", "Null", "NULL"})
SPECIAL_FLOATS = {".inf": float("inf"), "+.inf": float("inf"), "-.inf": float("-inf"), ".nan": float("nan")}
ESCAPES = {"0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r",
           "e": "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\", "N": "\x85", "_": "\xa0", "L": " ", "P": " "}
UNSUPPORTED = "Unsupported YAML syntax"


class _Rows(list):
    """The lines of one document. `open_end` is set when the source stops without a final line break."""
    open_end = False


def load_all(text):
    """Return every document in the text. Raise ValueError for syntax outside the subset."""
    documents, rows, started = [], _Rows(), False

    def close(last):
        if started or any(row.strip() and not row.lstrip().startswith("#") for row in rows):
            rows.open_end = last and not text.endswith(("\n", "\r"))
            documents.append(_document(rows))

    for line in text.splitlines():
        if line.startswith("%") and not started and not rows:
            continue
        match = DOCUMENT_START.match(line)
        if match or line.rstrip() == "...":
            close(False)
            rows, started = _Rows(), bool(match)
            if match and match["rest"] and not match["rest"].startswith("#"):
                rows.append(match["rest"])
            continue
        rows.append(line)
    close(True)
    return documents


def _document(rows):
    index = _next(rows, 0)
    if index >= len(rows):
        return None
    value, index = _node(rows, index, _indent(rows[index]), -1, 0)
    if _next(rows, index) < len(rows):
        raise ValueError(UNSUPPORTED)
    return value


def _indent(row):
    stripped = row.lstrip(" ")
    if stripped.startswith("\t"):
        raise ValueError("Tabs cannot indent YAML")
    return len(row) - len(stripped)


def _next(rows, index):
    """Index of the next row that holds content."""
    while index < len(rows):
        stripped = rows[index].strip()
        if stripped and not stripped.startswith("#"):
            return index
        index += 1
    return index


def _is_item(text):
    return text == "-" or text.startswith(("- ", "-\t"))


def _node(rows, index, indent, parent, depth):
    """Read the block node whose first row is `index`, written at column `indent` under a parent at `parent`."""
    if depth > MAX_DEPTH:
        raise ValueError("YAML nesting is too deep")
    text = rows[index][indent:]
    if _is_item(text):
        return _sequence(rows, index, indent, depth)
    if KEY.match(text):
        return _mapping(rows, index, indent, depth)
    return _scalar(rows, index, parent, text)


def _mapping(rows, index, indent, depth):
    result = {}
    while True:
        index = _next(rows, index)
        if index >= len(rows) or _indent(rows[index]) != indent:
            break
        text = rows[index][indent:]
        match = None if _is_item(text) else KEY.match(text)
        if match is None:
            raise ValueError("Expected a YAML mapping key")
        key = _resolve_key(match["key"])
        if key in result:
            raise ValueError("Duplicate YAML mapping key")
        rest = match["rest"]
        if rest is None or not rest.strip() or rest.lstrip().startswith("#"):
            follow = _next(rows, index + 1)
            if follow < len(rows) and _indent(rows[follow]) > indent:
                result[key], index = _node(rows, follow, _indent(rows[follow]), indent, depth + 1)
            elif follow < len(rows) and _indent(rows[follow]) == indent and _is_item(rows[follow][indent:]):
                result[key], index = _sequence(rows, follow, indent, depth + 1)  # a list written at the key's own column
            else:
                result[key], index = None, index + 1
        else:
            result[key], index = _scalar(rows, index, indent, rest)
    follow = _next(rows, index)
    if follow < len(rows) and _indent(rows[follow]) > indent:
        raise ValueError("Unexpected YAML indentation")
    return result, index


def _sequence(rows, index, indent, depth):
    result = []
    while True:
        index = _next(rows, index)
        if index >= len(rows) or _indent(rows[index]) != indent or not _is_item(rows[index][indent:]):
            break
        body = rows[index][indent + 1:]
        content = body.lstrip(" ")
        if not content or content.startswith("#"):
            follow = _next(rows, index + 1)
            if follow < len(rows) and _indent(rows[follow]) > indent:
                value, index = _node(rows, follow, _indent(rows[follow]), indent, depth + 1)
            else:
                value, index = None, index + 1
        elif _is_item(content) or KEY.match(content):
            # A nested block starts on the dash row. Blank the dash so the block reads at its own column.
            inner = indent + 1 + len(body) - len(content)
            rows[index] = " " * inner + content
            value, index = _node(rows, index, inner, indent, depth + 1)
        else:
            value, index = _scalar(rows, index, indent, content)
        result.append(value)
    return result, index


def _scalar(rows, index, parent, text):
    """Read the scalar that starts with `text` on row `index`. Its later rows sit deeper than column `parent`."""
    text = text.strip()
    if text[:1] in "&*!@`%":
        raise ValueError(UNSUPPORTED)
    if text[:1] in "|>":
        return _block_scalar(rows, index, parent, text)
    if text[:1] in "'\"":
        return _quoted(rows, index, text)
    if text[:1] in "[{":
        value, rest = _flow(text, 0, 0)
        if rest.strip() and not rest.lstrip().startswith("#"):
            raise ValueError(UNSUPPORTED)
        return value, index + 1
    parts = [_strip_comment(text)]
    index += 1
    while True:  # a plain scalar may continue on deeper rows; blank rows between them fold to line breaks
        follow, blanks = index, 0
        while follow < len(rows) and not rows[follow].strip():
            follow, blanks = follow + 1, blanks + 1
        if follow >= len(rows) or _indent(rows[follow]) <= parent or rows[follow].lstrip().startswith("#"):
            break
        piece = rows[follow].strip()
        if KEY.match(piece):
            raise ValueError("A mapping cannot start inside a plain YAML scalar")
        parts.append("\n" * blanks if blanks else " ")
        parts.append(_strip_comment(piece))
        index = follow + 1
    return (_resolve(parts[0]) if len(parts) == 1 else "".join(parts)), index


def _strip_comment(text):
    match = re.search(r"\s+#", text)
    return (text[:match.start()] if match else text).rstrip()


def _block_scalar(rows, index, parent, header):
    match = BLOCK_HEADER.match(header)
    if match is None:
        raise ValueError(UNSUPPORTED)
    style, chomp, explicit = match[1], match[2] or match[5] or "", match[3] or match[4]
    index += 1
    block = []
    while index < len(rows) and (not rows[index].strip() or _indent(rows[index]) > parent):
        block.append(rows[index])
        index += 1
    reached_end = index >= len(rows)
    trailing_blank = 0
    while block and not block[-1].strip():
        block.pop()
        trailing_blank += 1
    if not block:
        return "", index
    margin = max(parent, 0) + int(explicit) if explicit else min(_indent(row) for row in block if row.strip())
    lines = [row[margin:] for row in block]  # a row of spaces longer than the margin keeps the extra spaces
    if style == "|":
        body = "\n".join(lines)
    else:
        lines = [line if line.strip() else "" for line in lines]
        body = lines[0]
        for previous, line in zip(lines, lines[1:]):
            spaced = line.startswith((" ", "\t")) or previous.startswith((" ", "\t"))
            if not line:
                body += "\n"
            elif not previous or spaced:
                body += ("\n" if previous and spaced else "") + line
            else:
                body += " " + line
    final_break = not (reached_end and rows.open_end and not trailing_blank)
    if chomp == "-" or not final_break:
        return body, index
    return body + "\n" * (1 + trailing_blank if chomp == "+" else 1), index


def _quoted(rows, index, text):
    quote, body, parts = text[0], text[1:], []
    while True:
        end = _closing(body, quote, 0)
        if end is not None:
            tail = body[end + 1:].strip()
            if tail and not tail.startswith("#"):
                raise ValueError(UNSUPPORTED)
            parts.append(body[:end])
            break
        parts.append(body.rstrip())
        index += 1
        if index >= len(rows):
            raise ValueError("Unterminated quoted YAML scalar")
        body = rows[index].strip()
    folded = parts[0]
    for piece in parts[1:]:
        folded += "\n" if not piece else (piece if folded.endswith("\n") else " " + piece)
    return _unquote(folded, quote), index + 1


def _closing(text, quote, position):
    while position < len(text):
        char = text[position]
        if quote == '"' and char == "\\":
            position += 2
        elif char == quote and quote == "'" and text[position + 1:position + 2] == "'":
            position += 2
        elif char == quote:
            return position
        else:
            position += 1
    return None


def _unquote(body, quote):
    if quote == "'":
        return body.replace("''", "'")
    out, position = [], 0
    while position < len(body):
        char = body[position]
        if char != "\\":
            out.append(char)
            position += 1
            continue
        code = body[position + 1:position + 2]
        width = {"x": 2, "u": 4, "U": 8}.get(code)
        if width:
            digits = body[position + 2:position + 2 + width]
            if len(digits) != width or not re.fullmatch(r"[0-9a-fA-F]+", digits):
                raise ValueError("Invalid YAML escape")
            out.append(chr(int(digits, 16)))
            position += 2 + width
        elif code in ESCAPES:
            out.append(ESCAPES[code])
            position += 2
        else:
            raise ValueError("Invalid YAML escape")
    return "".join(out)


def _flow(text, position, depth):
    """Parse one single-line flow collection starting at `position`. Return the value and the text after it."""
    if depth > MAX_DEPTH:
        raise ValueError("YAML nesting is too deep")
    is_list = text[position] == "["
    closer = "]" if is_list else "}"
    result = [] if is_list else {}
    position += 1
    while True:
        position = _skip_spaces(text, position)
        if position >= len(text):
            raise ValueError("Unterminated YAML flow collection")
        if text[position] == closer:
            return result, text[position + 1:]
        value, position = _flow_value(text, position, depth, "," + closer if is_list else ",:" + closer)
        if is_list:
            result.append(value)
        else:
            position = _skip_spaces(text, position)
            item = None
            if text[position:position + 1] == ":":
                item, position = _flow_value(text, _skip_spaces(text, position + 1), depth, "," + closer)
            if isinstance(value, (list, dict)):
                raise ValueError(UNSUPPORTED)
            result[value] = item
        position = _skip_spaces(text, position)
        if text[position:position + 1] == ",":
            position += 1
        elif text[position:position + 1] != closer:
            raise ValueError("Unterminated YAML flow collection")


def _skip_spaces(text, position):
    while position < len(text) and text[position] in " \t":
        position += 1
    return position


def _flow_value(text, position, depth, stops):
    if position >= len(text):
        raise ValueError("Unterminated YAML flow collection")
    char = text[position]
    if char in "[{":
        value, rest = _flow(text, position, depth + 1)
        return value, len(text) - len(rest)
    if char in "'\"":
        end = _closing(text, char, position + 1)
        if end is None:
            raise ValueError("Unterminated quoted YAML scalar")
        return _unquote(text[position + 1:end], char), end + 1
    if char in "&*!":
        raise ValueError(UNSUPPORTED)
    end = position
    while end < len(text) and not (text[end] in stops and (text[end] != ":" or text[end + 1:end + 2] in ("", " "))):
        end += 1
    return _resolve(text[position:end].strip()), end


def _resolve_key(text):
    if text[:1] in "'\"":
        return _unquote(text[1:-1], text[0])
    return _resolve(text.strip())


def _resolve(text):
    """Type a plain scalar the way the YAML 1.1 safe schema does."""
    if text in NULL:
        return None
    if text in TRUE:
        return True
    if text in FALSE:
        return False
    sign = -1 if text.startswith("-") else 1
    digits = text.lstrip("+-").replace("_", "")
    if INT.match(text):
        return sign * int(digits)
    if HEX.match(text):
        return sign * int(digits[2:], 16)
    if OCTAL.match(text):
        return sign * int(digits, 8)
    if BINARY.match(text):
        return sign * int(digits[2:], 2)
    if SEXAGESIMAL.match(text):
        total = 0
        for part in digits.split(":"):
            total = total * 60 + int(part)
        return sign * total
    if FLOAT.match(text):
        return float(text.replace("_", ""))
    return SPECIAL_FLOATS.get(text.lower(), text) if text[-3:].lower() in ("inf", "nan") else text
