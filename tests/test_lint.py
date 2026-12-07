from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from server_json_check.__main__ import main as cli_main
from server_json_check.rules import lint


def server(**changes):
    doc = {'name': 'io.github.example-user/srv', 'description': 'Synthetic server', 'version': '1.2.3'}
    doc.update(changes)
    return doc


def errors(doc, check):
    return [f for f in lint(doc) if f['check_id'] == check and f['severity'] == 'error']


class LintTests(unittest.TestCase):
    def test_schema_passes_validator_fails(self):
        for name in ('a/b', 'com.example/a', '-x.y/srv', 'io.github.example-user/srv_'):
            with self.subTest(name=name):
                self.assertIn('passes', errors(server(name=name), 'name-and-namespace')[0]['message'])

    def test_name_missing_slashes_and_length(self):
        for name in ('', 'name', 'a/b/c', 'a', 'a' * 200 + '/ab'):
            self.assertTrue(errors(server(name=name), 'name-and-namespace'))
        doc = server()
        del doc['name']
        self.assertTrue(errors(doc, 'name-and-namespace'))

    def test_github_org_needs_owner_login(self):
        self.assertEqual([], lint(server(), 'github:example-user'))
        org = server(name='io.github.example-org/srv')
        message = lint(org, 'github:example-user')[0]['message']
        self.assertIn('github-org-owner', message)
        self.assertIn('github:<user> grants only personal namespace io.github.<user>/*', message)
        self.assertEqual([], lint(org, 'github-org-owner:example-org'))

    def test_domain_login_reverse_dns_and_disallowed_domains(self):
        for name in ('com.example/srv', 'com.example.api/srv'):
            self.assertEqual([], lint(server(name=name), 'domain:example.com'))
        for name in ('com.example2/srv', 'io.example/srv'):
            self.assertTrue(lint(server(name=name), 'domain:example.com'))
        for domain in ('example.github.io', 'svc.home.arpa'):
            self.assertTrue(lint(server(name='com.example/srv'), 'domain:' + domain))

    def test_version_ranges_rejected(self):
        for version in ('^1.2.3', '~1.2.3', '=1.2.3', '>=1.0.0', '<=1.0.0', '>1.0.0', '<1.0.0', '1.x', '1.2.*', '1 - 2', '1.2 || 1.3'):
            with self.subTest(version=version):
                self.assertTrue(errors(server(version=version), 'version'))
                doc = server(packages=[{'registryType': 'npm', 'identifier': 'example', 'version': version, 'transport': {'type': 'stdio'}}])
                self.assertTrue(any(f['pointer'] == '/packages/0/version' for f in errors(doc, 'version')))

    def test_latest_reserved(self):
        self.assertTrue(errors(server(version='latest'), 'version'))
        doc = server(packages=[{'registryType': 'npm', 'identifier': 'example', 'version': 'latest', 'transport': {'type': 'stdio'}}])
        self.assertTrue(any(f['pointer'] == '/packages/0/version' for f in errors(doc, 'version')))

    def run_doc_exit(self, doc):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch('builtins.open', return_value=io.StringIO(json.dumps(doc))), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            return cli_main(['synthetic.json']), stdout.getvalue(), stderr.getvalue()

    def test_bare_star_version_is_gap_warning(self):
        for version in ('*', 'x', 'X', '1.x.x.x'):
            doc = server(version=version)
            findings = lint(doc)
            self.assertEqual('version', findings[0]['check_id'])
            self.assertEqual('warning', findings[0]['severity'])
            self.assertEqual('/version', findings[0]['pointer'])
            self.assertFalse(any(f['severity'] == 'error' for f in findings))
            self.assertIn('registry gap', findings[0]['message'])
            code, out, err = self.run_doc_exit(doc)
            self.assertEqual((0, ''), (code, err))
            self.assertIn('version warning:', out)

    def test_non_semver_and_leading_zero_version_info(self):
        for version in ('2025.06.18', '2025-06-18', 'v1.0'):
            doc = server(version=version)
            findings = lint(doc)
            self.assertEqual(('version', 'info', '/version'), (findings[0]['check_id'], findings[0]['severity'], findings[0]['pointer']))
            code, _, err = self.run_doc_exit(doc)
            self.assertEqual((0, ''), (code, err))
        self.assertIn('leading zeros', lint(server(version='2025.06.18'))[0]['message'])
        for version in ('2025.6.18', 'v1.2.3'):
            self.assertEqual([], lint(server(version=version)))

    def test_meta_other_key_dropped_warning(self):
        doc = server(_meta={'a~/b': {}, 'io.modelcontextprotocol.registry/publisher-provided': {}})
        result = lint(doc)
        self.assertEqual(1, len(result))
        self.assertEqual(('/_meta/a~0~1b', 'meta-size', 'warning'), (result[0]['pointer'], result[0]['check_id'], result[0]['severity']))
        code, _, err = self.run_doc_exit(doc)
        self.assertEqual((0, ''), (code, err))

    def test_publisher_meta_over_4096(self):
        key = 'io.modelcontextprotocol.registry/publisher-provided'
        self.assertEqual([], lint(server(_meta={key: {'x': 'a' * 4088}})))
        self.assertTrue(errors(server(_meta={key: {'x': 'a' * 4089}}), 'meta-size'))

    def test_schema_field_limits_and_wrong_types(self):
        self.assertTrue(errors(server(description='x' * 101, packages='bad', remotes=[None]), 'meta-size'))
        self.assertTrue(errors(server(packages='bad'), 'packages-and-ownership'))
        self.assertTrue(errors(server(remotes=[None]), 'transports-and-remotes'))
        self.assertEqual(1, self.run_doc_exit(server(packages='bad', remotes=[None]))[0])
        cases = [
            ({'title': '   '}, '/title'),
            ({'websiteUrl': 'http://example.com'}, '/websiteUrl'),
            ({'websiteUrl': 'https://example.com/<bad>'}, '/websiteUrl'),
            ({'icons': [{'src': 'http://example.com/icon'}]}, '/icons/0/src'),
            ({'icons': [{'src': 'https://example.com/' + 'x' * 256}]}, '/icons/0/src'),
            ({'icons': [{'src': 'https://example.com/icon', 'mimeType': 'bad'}]}, '/icons/0/mimeType'),
            ({'icons': [{'src': 'https://example.com/icon', 'sizes': ['bad']}]}, '/icons/0/sizes'),
            ({'icons': [{'src': 'https://example.com/icon', 'theme': 'bad'}]}, '/icons/0/theme'),
            ({'repository': {'url': 'https://example.com/repo', 'source': 'github'}}, '/repository/url'),
            ({'repository': {'url': 'https://github.com/example/repo', 'source': 'github', 'subfolder': '../bad'}}, '/repository/subfolder'),
            ({'repository': {'url': 'https://github.com/example/repo', 'source': 'bad'}}, '/repository/source'),
        ]
        for changes, pointer in cases:
            with self.subTest(pointer=pointer, changes=changes):
                self.assertTrue(any(f['pointer'] == pointer for f in errors(server(**changes), 'meta-size')))

    def test_cli_clean_sample_exit_0(self):
        args = ['--login', 'github:example-user', '--npm', 'samples/clean_package.json', '--pypi-readme', 'samples/clean_pypi_readme.txt', '--oci-labels', 'samples/clean_oci_labels.json', 'samples/clean_server.json']
        result = self.run_cli(*args)
        self.assertEqual((0, ''), (result.returncode, result.stdout))
        result = self.run_cli('--json', *args)
        self.assertEqual(0, result.returncode)
        self.assertTrue(json.loads(result.stdout)['ok'])

    def test_cli_bad_sample_exit_1(self):
        result = self.run_cli('samples/bad_server.json')
        self.assertEqual(1, result.returncode)
        self.assertIn('samples/bad_server.json:/name name-and-namespace error:', result.stdout)
        self.assertEqual(self.run_cli('--json', 'samples/bad_server.json').stdout, self.run_cli('--json', 'samples/bad_server.json').stdout)

    def test_cli_help_and_exit_2_errors(self):
        for flag in ('-h', '--help'):
            self.assertEqual(0, self.run_cli(flag).returncode)
        for args in ((), ('--bad',), ('--bad', '--help'), ('--login', 'bad', '--help'),
                     ('samples/malformed.json',), ('samples/duplicate_keys.json',),
                     ('samples/non_object.json',), ('missing-file',), ('samples',),
                     ('samples/clean_server.json', 'samples/clean_server.json'),
                     ('--login',), ('--npm',), ('--pypi-readme',), ('--oci-labels',),
                     ('--login', 'bad', 'samples/clean_server.json'),
                     ('--login', 'github:example-user', '--login', 'github:example-user', 'samples/clean_server.json'),
                     ('--npm', 'samples/clean_package.json', '--npm', 'samples/clean_package.json', 'samples/clean_server.json')):
            with self.subTest(args=args):
                result = self.run_cli(*args)
                self.assertEqual(2, result.returncode)
                self.assertEqual('', result.stdout)
                self.assertTrue(result.stderr)

    @staticmethod
    def run_cli(*args):
        return subprocess.run([sys.executable, '-B', '-m', 'server_json_check', *args], capture_output=True, text=True, check=False)
