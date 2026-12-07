from __future__ import annotations

import json
import unittest

from server_json_check.gojson import go_json_size, go_number
from server_json_check.rules import lint
from test_lint import server, errors

KEY = 'io.modelcontextprotocol.registry/publisher-provided'
POINTER = '/_meta/io.modelcontextprotocol.registry~1publisher-provided'


def meta_errors(meta_value):
    doc = json.loads(json.dumps(server(_meta={KEY: meta_value})))
    return [f for f in errors(doc, 'meta-size') if f['pointer'] == POINTER]


class GoNumberTests(unittest.TestCase):
    def test_matches_go_float64_marshal(self):
        # Expected text is what Go's json.Marshal writes for a float64.
        cases = [
            (1e20, '100000000000000000000'),
            (1e21, '1e+21'),
            (1.0, '1'),
            (100, '100'),
            (0.1, '0.1'),
            (-2.5, '-2.5'),
            (1.5e-6, '0.0000015'),
            (1e-6, '0.000001'),
            (1e-7, '1e-7'),
            (1.234e-10, '1.234e-10'),
            (-0.0, '-0'),
            (0, '0'),
            (1.5e300, '1.5e+300'),
            (12345678901234567890, '12345678901234567000'),
        ]
        for value, text in cases:
            with self.subTest(value=value):
                self.assertEqual(text, go_number(value))


class GoSizeTests(unittest.TestCase):
    def test_string_escapes_match_go(self):
        # Go keeps \b and \f short; other control bytes take six bytes.
        self.assertEqual(len('"\\b\\f\\n\\r\\t\\"\\\\"'), go_json_size('\b\f\n\r\t"\\'))
        self.assertEqual(len('"\\u0001\\u001f"'), go_json_size('\x01\x1f'))
        self.assertEqual(len('"\\u003c\\u003e\\u0026\\u2028\\u2029"'), go_json_size('<>&\u2028\u2029'))
        self.assertEqual(len('"é"'.encode('utf-8')), go_json_size('é'))
        self.assertEqual(len('"\ufffd"'.encode('utf-8')), go_json_size('\ud800'))

    def test_containers(self):
        self.assertEqual(len('{"a":[1,true,null],"b":{}}'), go_json_size({'a': [1.0, True, None], 'b': {}}))
        self.assertEqual(len('[]'), go_json_size([]))

    def test_backspace_and_form_feed_metadata_fits(self):
        # Go marshals 682 backspaces as 682 two-byte escapes: 1,372 bytes total.
        for char in ('\b', '\f'):
            with self.subTest(char=repr(char)):
                self.assertEqual(1372, go_json_size({'x': char * 682}))
                self.assertEqual([], meta_errors({'x': char * 682}))

    def test_exponent_numbers_counted_as_go_writes_them(self):
        value = {'x': [1e20] * 200}
        self.assertEqual(len('{"x":[]}') + 200 * 21 + 199, go_json_size(value))
        self.assertTrue(meta_errors(value))

    def test_float_with_zero_fraction_counted_short(self):
        # Python writes 1.0 as "1.0"; Go writes "1".
        value = {'x': [1.0] * 1500}
        self.assertEqual(len('{"x":[]}') + 1500 + 1499, go_json_size(value))
        self.assertEqual([], meta_errors(value))

    def test_lone_surrogate_does_not_crash(self):
        self.assertEqual([], meta_errors({'x': '\ud800'}))
        self.assertEqual([], lint(server(_meta={KEY: {'x': '\ud800'}})))


if __name__ == '__main__':
    unittest.main()
