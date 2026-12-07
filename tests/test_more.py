from __future__ import annotations

import unittest

from server_json_check.rules import lint
from test_lint import server, errors


def package(kind='npm', identifier='example', **fields):
    result = {'registryType': kind, 'identifier': identifier, 'transport': {'type': 'stdio'}}
    if kind in ('npm', 'pypi', 'nuget', 'cargo'):
        result['version'] = '1.2.3'
    result.update(fields)
    return result


class MoreTests(unittest.TestCase):
    def test_registry_mirror_rejected(self):
        for kind in ('npm', 'pypi', 'nuget', 'cargo'):
            self.assertFalse(errors(server(packages=[package(kind)]), 'packages-and-ownership'))
            self.assertTrue(errors(server(packages=[package(kind, registryBaseUrl='https://registry.yarnpkg.com' if kind == 'npm' else 'https://mirror.example')]), 'packages-and-ownership'))
        self.assertTrue(errors(server(packages=[package('unknown')]), 'packages-and-ownership'))

    def test_oci_registry_allowlist_and_forbidden_fields(self):
        for image in ('docker.io/a/b', 'ghcr.io/a/b', 'quay.io/a/b', 'mcr.microsoft.com/a/b', 'us-docker.pkg.dev/a/b', 'myreg.azurecr.io/a/b', 'owner/img:1.0.0'):
            self.assertFalse(errors(server(packages=[package('oci', image)]), 'packages-and-ownership'), image)
        for image in ('private.example/a/b', 'ghcr.io:443/a', 'pkg.dev/a'):
            self.assertTrue(errors(server(packages=[package('oci', image)]), 'packages-and-ownership'), image)
        for field in ('registryBaseUrl', 'version', 'fileSha256'):
            self.assertTrue(errors(server(packages=[package('oci', 'ghcr.io/a/b', **{field: 'x'})]), 'packages-and-ownership'))

    def test_mcpb_release_url_and_file_sha256(self):
        sha = 'a' * 64
        for url in ('https://github.com/example/mcp/releases/download/v1/mcp.zip', 'https://gitlab.com/example/mcp/-/releases/v1/downloads/mcp.zip'):
            self.assertFalse(errors(server(packages=[package('mcpb', url, fileSha256=sha)]), 'packages-and-ownership'))
        for sha_value in ('', 'A' * 64, 'abc'):
            self.assertTrue(errors(server(packages=[package('mcpb', 'https://github.com/example/mcp/releases/download/v1/a', fileSha256=sha_value)]), 'packages-and-ownership'))
        valid = 'https://github.com/example/mcp/releases/download/v1/mcp.zip'
        cases = [
            (package('mcpb', valid), '/packages/0/fileSha256'),
            (package('mcpb', valid, fileSha256=sha, registryBaseUrl='https://example.com'), '/packages/0/registryBaseUrl'),
            (package('mcpb', 'https://github.com/example/server/releases/download/v1/file.zip', fileSha256=sha), '/packages/0/identifier'),
            (package('mcpb', 'https://example.com/example/mcp/releases/download/v1/file.zip', fileSha256=sha), '/packages/0/identifier'),
            (package('mcpb', 'https://github.com/example/mcp/archive/v1/file.zip', fileSha256=sha), '/packages/0/identifier'),
            (package('npm', fileSha256=sha), '/packages/0/fileSha256'),
        ]
        for item, pointer in cases:
            with self.subTest(item=item):
                self.assertIn(pointer, [f['pointer'] for f in errors(server(packages=[item]), 'packages-and-ownership')])

    def test_package_dot_segments_spaces_and_ownership_cap(self):
        for value in ('a b', '.', '..'):
            self.assertTrue(errors(server(packages=[package(identifier=value)]), 'packages-and-ownership'))
        for kind, version in (('npm', '.'), ('npm', '..'), ('nuget', '..+build')):
            self.assertTrue(errors(server(packages=[package(kind, version=version)]), 'packages-and-ownership'))
        for kind in ('npm', 'pypi', 'cargo'):
            for version in ('.+build', '..+build'):
                self.assertFalse(errors(server(packages=[package(kind, version=version)]), 'packages-and-ownership'))
        self.assertTrue(errors(server(packages=[package(identifier='p' + str(i)) for i in range(17)]), 'packages-and-ownership'))

    def test_pypi_token_boundary(self):
        marker = 'mcp-name: io.github.example-user/srv'
        for suffix in ('', ' ', '\n', '<', '-->', '--!>'):
            self.assertEqual([], lint(server(), sidecars={'--pypi-readme': marker + suffix}))
        self.assertIn('glued', lint(server(), sidecars={'--pypi-readme': marker + 'X'})[0]['message'])
        self.assertEqual([], lint(server(), sidecars={'--pypi-readme': marker + 'X ' + marker}))

    def test_npm_mcpname_mismatch(self):
        self.assertEqual([], lint(server(), sidecars={'--npm': {'mcpName': server()['name']}}))
        for val in ({}, {'mcpName': 'other'}):
            self.assertTrue(any(f['check_id'] == 'packages-and-ownership' and f['severity'] == 'error' for f in lint(server(), sidecars={'--npm': val})))

    def test_oci_labels_ownership(self):
        key = 'io.modelcontextprotocol.server.name'
        self.assertEqual([], lint(server(), sidecars={'--oci-labels': {key: server()['name']}}))
        for val in ({}, {key: 'other'}):
            self.assertTrue(any(f['check_id'] == 'packages-and-ownership' and f['severity'] == 'error' for f in lint(server(), sidecars={'--oci-labels': val})))

    def test_stdio_with_url_rejected(self):
        for transport in ({'type': 'stdio', 'url': 'http://localhost'}, {'type': 'sse'}, {'type': 'streamable-http'}):
            self.assertTrue(errors(server(packages=[package(transport=transport)]), 'transports-and-remotes'))
        self.assertFalse(errors(server(packages=[package(transport={'type': 'streamable-http', 'url': 'http://localhost:8080/mcp'})]), 'transports-and-remotes'))

    def test_package_url_template_vars_and_arguments(self):
        transport = {'type': 'sse', 'url': 'https://example.com/{token}'}
        self.assertFalse(errors(server(packages=[package(transport=transport, environmentVariables=[{'name': 'token'}])]), 'transports-and-remotes'))
        self.assertTrue(errors(server(packages=[package(transport=transport)]), 'transports-and-remotes'))
        for bad_url, var_name in (('https://example.com/{bad name}', 'bad name'), ('https://example.com/\t{token}', 'token')):
            with self.subTest(bad_url=bad_url):
                bad_transport = {'type': 'sse', 'url': bad_url}
                self.assertTrue(errors(server(packages=[package(transport=bad_transport, environmentVariables=[{'name': var_name}])]), 'transports-and-remotes'))
        for field in ('runtimeArguments', 'packageArguments'):
            for arg in ({'type': 'named', 'name': 'token'}, {'type': 'positional', 'valueHint': 'token'}):
                with self.subTest(field=field, arg=arg):
                    self.assertFalse(errors(server(packages=[package(transport=transport, **{field: [arg]})]), 'transports-and-remotes'))
            for arg in ([{'type': 'named', 'name': 'bad' + char} for char in '<> $'] +
                        [{'type': 'named', 'name': '--foo', key: '--foobar'} for key in ('value', 'default')] +
                        [{'type': 'positional'}]):
                with self.subTest(field=field, arg=arg):
                    findings = errors(server(packages=[package(**{field: [arg]})]), 'transports-and-remotes')
                    self.assertTrue(any(f['pointer'].startswith('/packages/0/' + field + '/0') for f in findings))

    def test_remote_private_targets_rejected(self):
        for host in ('127-0-0-1.sslip.io', 'srv.home.arpa', '10.0.0.5', '100.64.0.1', '169.254.169.254', '[::1]', '[::ffff:127.0.0.1]', '0a000001.nip.io', 'fe80--1.sslip.io', 'api.internal'):
            with self.subTest(host=host):
                self.assertTrue(errors(server(remotes=[{'type': 'sse', 'url': 'https://' + host + '/mcp'}]), 'transports-and-remotes'))
        for remote in ({'type': 'sse', 'url': 'http://api.example.com/mcp'}, {'type': 'sse', 'url': 'https://user' + '@' + 'api.example.com/mcp'}, {'type': 'stdio', 'url': 'https://api.example.com/mcp'}, {'type': 'sse', 'url': 'https://{host}/mcp', 'variables': {'host': {'value': '10.0.0.5'}}}, {'type': 'sse', 'url': 'https://{host}/mcp', 'variables': {'host': {'value': 'user' + '@' + 'example.com'}}}):
            self.assertTrue(errors(server(remotes=[remote]), 'transports-and-remotes'))
        self.assertFalse(errors(server(remotes=[{'type': 'sse', 'url': 'https://93-184-216-34.sslip.io/mcp'}]), 'transports-and-remotes'))
        self.assertFalse(errors(server(remotes=[{'type': 'sse', 'url': 'https://{host}/mcp', 'variables': {'host': {'default': 'localhost'}}}]), 'transports-and-remotes'))
        combo_blocked = {'type': 'sse', 'url': 'https://{a}-{b}.sslip.io/mcp', 'variables': {'a': {'value': '127-0'}, 'b': {'value': '0-1'}}}
        self.assertTrue(errors(server(remotes=[combo_blocked]), 'transports-and-remotes'))
        combo_many = {'type': 'sse', 'url': 'https://{a}-{b}.example.com/mcp', 'variables': {'a': {'choices': [str(i) for i in range(6)]}, 'b': {'choices': [str(i) for i in range(6)]}}}
        self.assertTrue(any(f['pointer'] == '/remotes' for f in errors(server(remotes=[combo_many]), 'transports-and-remotes')))

    def test_remote_host_lookup_cap(self):
        remotes = [{'type': 'sse', 'url': 'https://host' + str(i) + '.example.com/mcp'} for i in range(33)]
        self.assertTrue(errors(server(remotes=remotes), 'transports-and-remotes'))
        for remote in remotes:
            remote['url'] = remote['url'].replace('/mcp', '/{path}')
            remote['variables'] = {'path': {}}
        self.assertFalse(errors(server(remotes=remotes[:32]), 'transports-and-remotes'))
        self.assertTrue(any(f['pointer'] == '/remotes' for f in errors(server(remotes=remotes), 'transports-and-remotes')))
        ips = [{'type': 'sse', 'url': 'https://8.8.8.' + str(i) + '/mcp'} for i in range(1, 34)]
        self.assertFalse(errors(server(remotes=ips), 'transports-and-remotes'))
        for name in ('a~b', 'a/b', 'a~/b'):
            remote = {'type': 'sse', 'url': 'https://{' + name + '}/mcp', 'variables': {name: None}}
            pointer = '/remotes/0/variables/' + name.replace('~', '~0').replace('/', '~1')
            self.assertIn(pointer, [f['pointer'] for f in errors(server(remotes=[remote]), 'transports-and-remotes')])

    def test_submission_and_nested_string_size_limits(self):
        self.assertTrue(any(f['pointer'] == '/' for f in errors(server(extra='a' * 131073), 'meta-size')))
        findings = errors(server(packages=[package(extra='é' * 2049)]), 'meta-size')
        self.assertTrue(any(f['pointer'] == '/packages/0/extra' for f in findings))
        remote_findings = errors(server(remotes=[{'type': 'sse', 'url': 'https://example.com', 'extra': 'é' * 2049}]), 'meta-size')
        self.assertTrue(any(f['pointer'] == '/remotes/0/extra' for f in remote_findings))
        key = 'é' * 2049 + '~/x'
        for field, item in (('packages', package(variables={key: {}})),
                            ('remotes', {'type': 'sse', 'url': 'https://example.com', 'variables': {key: {}}})):
            findings = errors(server(**{field: [item]}), 'meta-size')
            pointer = '/' + field + '/0/variables/' + key.replace('~', '~0').replace('/', '~1')
            self.assertTrue(any(f['pointer'] == pointer and 'validateSubmissionSize' in f['message'] for f in findings))
        remote = {'type': 'sse', 'url': 'https://127.0.0.1'}
        self.assertTrue(all('validateRemoteTransport' in f['message'] for f in errors(server(remotes=[remote]), 'transports-and-remotes')))
        for char in ('<', '>', '&', '\u2028', '\u2029'):
            with self.subTest(char=char):
                meta = {'io.modelcontextprotocol.registry/publisher-provided': {'x': char * 682}}
                self.assertTrue(any(f['pointer'] == '/_meta/io.modelcontextprotocol.registry~1publisher-provided' for f in errors(server(_meta=meta), 'meta-size')))
        self.assertTrue(any(f['pointer'] == '/' for f in errors(server(extra='<' * 21850), 'meta-size')))
