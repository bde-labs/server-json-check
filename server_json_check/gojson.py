"""Byte length of a value as Go's encoding/json Marshal writes it.

The registry measures size limits on Go's output, not Python's. Two
differences matter:

* Strings. Go (1.22 and later) keeps the short escapes \\b, \\f, \\n, \\r
  and \\t, writes other control characters as \\u00XX, and HTML-escapes
  <, > and & as well as U+2028 and U+2029 as \\uXXXX. Invalid UTF-8
  (here: lone surrogates) becomes U+FFFD.
* Numbers. Values decoded into interface{} are float64. Go writes them
  with strconv 'f' format (shortest digits) unless the magnitude is below
  1e-6 or at least 1e21, where it uses 'e' format with a trimmed negative
  exponent. So 1e20 is "100000000000000000000" and 1.0 is "1".
"""
from __future__ import annotations

import decimal
import math

_SHORT = {'"': 2, '\\': 2, '\b': 2, '\f': 2, '\n': 2, '\r': 2, '\t': 2}
_HTML = {'<', '>', '&', '\u2028', '\u2029'}


def go_number(value) -> str:
    """Return the text Go's json.Marshal writes for a float64 value."""
    f = float(value)
    if math.isnan(f) or math.isinf(f):
        # Go refuses these. Keep a stable, short placeholder.
        return repr(f)
    if f == 0:
        return '-0' if math.copysign(1.0, f) < 0 else '0'
    sign = '-' if f < 0 else ''
    parts = decimal.Decimal(repr(abs(f))).normalize().as_tuple()
    digits = ''.join(str(d) for d in parts.digits)
    exp = parts.exponent
    if abs(f) < 1e-6 or abs(f) >= 1e21:
        sci = exp + len(digits) - 1
        mantissa = digits[0] + ('.' + digits[1:] if len(digits) > 1 else '')
        tail = '+' + str(sci).rjust(2, '0') if sci >= 0 else '-' + str(-sci)
        return sign + mantissa + 'e' + tail
    if exp >= 0:
        return sign + digits + '0' * exp
    point = len(digits) + exp
    if point > 0:
        return sign + digits[:point] + '.' + digits[point:]
    return sign + '0.' + '0' * (-point) + digits


def _string_size(text: str) -> int:
    total = 2
    for ch in text:
        if ch in _SHORT:
            total += _SHORT[ch]
        elif ch < ' ' or ch in _HTML:
            total += 6
        elif '\ud800' <= ch <= '\udfff':
            total += 3
        else:
            total += len(ch.encode('utf-8'))
    return total


def go_json_size(value) -> int:
    """Return len(json.Marshal(value)) for a JSON-decoded Python value."""
    if value is None:
        return 4
    if value is True:
        return 4
    if value is False:
        return 5
    if isinstance(value, str):
        return _string_size(value)
    if isinstance(value, (int, float)):
        try:
            return len(go_number(value))
        except OverflowError:
            return len(str(value))
    if isinstance(value, dict):
        inner = sum(_string_size(str(k)) + 1 + go_json_size(v) for k, v in value.items())
        return 2 + inner + max(len(value) - 1, 0)
    if isinstance(value, list):
        return 2 + sum(go_json_size(v) for v in value) + max(len(value) - 1, 0)
    raise TypeError('not a JSON value: ' + type(value).__name__)
