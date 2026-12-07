from __future__ import annotations

import re
from urllib.parse import urlsplit


def check_packages(doc, sidecars, add):
    source = 'internal/validators/package.go ValidatePackage'
    def error(ptr, message, src=source):
        add(ptr, 'packages-and-ownership', 'error', src, message)
    packages = doc.get('packages', [])
    if not isinstance(packages, list):
        error('/packages', 'packages must be an array')
        packages = []
    seen = set()
    mirrors = {'npm': 'https://registry.npmjs.org', 'pypi': 'https://pypi.org', 'nuget': 'https://api.nuget.org/v3/index.json', 'cargo': 'https://crates.io'}
    for i, p in enumerate(packages):
        ptr = '/packages/' + str(i)
        if not isinstance(p, dict):
            error(ptr, 'package must be an object')
            continue
        kind = p.get('registryType')
        if not isinstance(kind, str) or kind not in (*mirrors, 'oci', 'mcpb'):
            error(ptr + '/registryType', 'unknown registry type')
        identifier = p.get('identifier')
        if not isinstance(identifier, str) or not identifier or ' ' in identifier or identifier in ('.', '..'):
            error(ptr + '/identifier', 'invalid identifier')
        sha = p.get('fileSha256')
        if 'fileSha256' in p and (not isinstance(sha, str) or not re.fullmatch(r'[a-f0-9]{64}', sha)):
            error(ptr + '/fileSha256', 'invalid SHA-256')
        base = p.get('registryBaseUrl', '')
        version = p.get('version', '')
        if not isinstance(base, str):
            error(ptr + '/registryBaseUrl', 'registry base URL must be a string')
        if isinstance(kind, str) and kind in mirrors:
            if not isinstance(version, str) or not version or (version.split('+')[0] if kind == 'nuget' else version) in ('.', '..'):
                error(ptr + '/version', 'package version is required and must not be a dot segment')
            if base and base != mirrors[kind]:
                error(ptr + '/registryBaseUrl', 'registry mirror is not allowed')
            if 'fileSha256' in p:
                error(ptr + '/fileSha256', 'file SHA-256 is not allowed')
        if kind == 'oci':
            for key in ('registryBaseUrl', 'version', 'fileSha256'):
                if p.get(key):
                    error(ptr + '/' + key, 'field is not allowed for OCI')
            if isinstance(identifier, str):
                image = identifier.split('@', 1)[0]
                parts = image.split('/', 1)
                first = parts[0]
                explicit = '.' in first or ':' in first or first == 'localhost'
                host = first if explicit else 'docker.io'
                remainder = parts[1] if explicit and len(parts) > 1 else ('' if explicit else image)
                dns = r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*'
                allowed = host in ('docker.io', 'registry-1.docker.io', 'index.docker.io', 'ghcr.io', 'quay.io', 'mcr.microsoft.com') or any(host.endswith('.' + suffix) and re.fullmatch(dns, host[:-(len(suffix)+1)]) for suffix in ('pkg.dev', 'azurecr.io'))
                if not allowed or not remainder:
                    error(ptr + '/identifier', 'OCI registry or image is not allowed', 'internal/validators/registries/oci.go isAllowedRegistry')
        if kind == 'mcpb':
            if base:
                error(ptr + '/registryBaseUrl', 'registry base URL is not allowed')
            if not sha:
                error(ptr + '/fileSha256', 'file SHA-256 is required')
            try:
                url = urlsplit(identifier if isinstance(identifier, str) else '')
                gh = r'/[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9._-]+/releases/download/[^/]+/[^/]+'
                gl = r'/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*/-/'
                valid = (url.netloc in ('github.com', 'www.github.com') and re.fullmatch(gh, url.path)) or (url.netloc in ('gitlab.com', 'www.gitlab.com') and re.fullmatch(gl + r'(?:releases/[^/]+/downloads/[^/]+|package_files/[0-9]+/download)', url.path))
                if url.scheme != 'https' or not valid or 'mcp' not in identifier.lower() or any(c.isspace() for c in identifier):
                    error(ptr + '/identifier', 'invalid MCPB release URL', 'internal/validators/registries/mcpb.go validateMCPBUrl')
            except ValueError:
                error(ptr + '/identifier', 'invalid MCPB release URL')
        values = tuple(repr(p.get(k)) for k in ('registryType', 'registryBaseUrl', 'identifier', 'version', 'fileSha256'))
        if values not in seen:
            seen.add(values)
            if len(seen) > 16:
                error(ptr, 'too many ownership checks', 'internal/validators/package.go ownershipCheckIndices')
    name = doc.get('name')
    if not isinstance(name, str) or not name:
        return
    def position(kind):
        return next(('/packages/' + str(i) for i, p in enumerate(packages) if isinstance(p, dict) and p.get('registryType') == kind), '/')
    if '--npm' in sidecars and sidecars['--npm'].get('mcpName') != name:
        error(position('npm'), 'mcpName does not match', 'internal/validators/registries/npm.go ValidateNPM')
    if '--oci-labels' in sidecars and sidecars['--oci-labels'].get('io.modelcontextprotocol.server.name') != name:
        error(position('oci'), 'OCI label does not match', 'internal/validators/registries/oci.go ValidateOCI')
    if '--pypi-readme' in sidecars:
        text = sidecars['--pypi-readme']
        marker = 'mcp-name: ' + name
        start = 0
        found = False
        glued = False
        while True:
            index = text.find(marker, start)
            if index < 0:
                break
            tail = text[index + len(marker):]
            if not tail or tail.startswith(('-->', '--!>')) or not re.fullmatch(r'[A-Za-z0-9._/-]', tail[0]):
                found = True
                break
            glued = True
            start = index + len(marker)
        if not found:
            error(position('pypi'), 'mcp-name token has a glued trailing character' if glued else 'mcp-name token is absent', 'internal/validators/registries/mcpname.go containsMCPNameToken')
