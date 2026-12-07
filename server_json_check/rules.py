from __future__ import annotations

import re

from .gojson import go_json_size


def lint(doc, login=None, sidecars=None):
    findings = []
    def add(pointer, check, severity, source, message):
        findings.append({'pointer': pointer, 'check_id': check, 'severity': severity, 'source': source, 'message': source + ': ' + message})
    name = doc.get('name')
    source = 'internal/validators/validators.go parseServerName'
    if not isinstance(name, str) or not name:
        add('/name', 'name-and-namespace', 'error', source, 'name is required')
    else:
        schema = 3 <= len(name) <= 200 and re.fullmatch(r'[A-Za-z0-9.-]+/[A-Za-z0-9._-]+', name)
        valid = re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]/[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]', name)
        if not schema or not valid:
            message = 'name passes the 2025-12-11 JSON Schema but fails serverNameRegex' if schema and not valid else 'invalid name or schema length'
            add('/name', 'name-and-namespace', 'error', source, message)
        if valid and login:
            kind, value = login.split(':', 1)
            namespace = name.split('/')[0]
            if kind == 'domain':
                domain = value.lower()
                blocked = any(domain == suffix or domain.endswith('.' + suffix) for suffix in ('github.io', 'localhost', 'internal', 'local', 'home.arpa'))
                reverse = '.'.join(reversed(domain.split('.')))
                authorized = not blocked and (namespace == reverse or namespace.startswith(reverse + '.'))
            else:
                authorized = namespace == 'io.github.' + value
            if not authorized:
                add('/name', 'name-and-namespace', 'error', 'internal/api/handlers/v0/auth/common.go BuildPermissions', 'login does not authorize namespace; github:<user> grants only personal namespace io.github.<user>/*; organization namespaces require github-org-owner:<org>')
    packages = doc.get('packages', [])
    versions = [('/version', doc.get('version'), True)]
    if isinstance(packages, list):
        versions += [('/packages/{}/version'.format(i), p['version'], False) for i, p in enumerate(packages) if isinstance(p, dict) and 'version' in p]
    number = r'v?[0-9]+(?:\.[0-9]+){0,3}(?:-[0-9A-Za-z.-]+)?'
    ws = r'[ \t\n\f\r]'
    wildcard = r'(?:v?[0-9]+|x|X|\*)(?:\.(?:[0-9]+|x|X|\*))'
    semver = r'v?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?'
    for pointer, value, required in versions:
        src = 'internal/validators/validators.go validateVersion'
        if not isinstance(value, str) or (required and not value) or (isinstance(value, str) and len(value) > 255):
            add(pointer, 'version', 'error', src, 'invalid version')
            continue
        if not value:
            continue
        t = value.strip(' \t\n\f\r')
        patterns = [r'(?:\^|~|>=|<=|>|<|=)' + ws + '*' + number, number + ws + '-' + ws + '*' + number, number + ws + r'*(?:\|\|' + ws + '*' + number + ws + '*)+', wildcard + r'{1,2}(?:-[0-9A-Za-z.-]+)?']
        is_range = any(re.fullmatch(p, t) for p in patterns[:3]) or (any(c in t for c in 'xX*') and re.fullmatch(patterns[3], t))
        if value == 'latest' or is_range:
            add(pointer, 'version', 'error', src + ' looksLikeVersionRange', 'reserved or range version')
        elif t in ('*', 'x', 'X') or (any(c in t for c in 'xX*') and re.fullmatch(wildcard + r'{3,}(?:-[0-9A-Za-z.-]+)?', t)):
            add(pointer, 'version', 'warning', src + ' looksLikeVersionRange', 'registry gap: wildcard accepted')
        elif required and not re.fullmatch(semver, value):
            detail = 'leading zeros prevent semver parsing; ' if re.match(r'v?[0-9]+\.[0-9]+\.[0-9]+', value) and re.search(r'(?:^|\.)0[0-9]+', value.lstrip('v')) else ''
            add(pointer, 'version', 'info', 'internal/service/versioning.go IsSemanticVersion', detail + 'non-semver versions are always marked latest')
    # internal/validators/submission_size.go and validatePublisherExtensions.
    size = go_json_size
    def pointer_part(s):
        return str(s).replace('~', '~0').replace('/', '~1')
    if size(doc) > 131072:
        add('/', 'meta-size', 'error', 'internal/validators/submission_size.go validateSubmissionSize', 'submission is too large')
    def walk(value, path, variables=False):
        if isinstance(value, str) and len(value.encode('utf-8')) > 4096:
            add(path, 'meta-size', 'error', 'internal/validators/submission_size.go validateSubmissionSize', 'string is too large')
        elif isinstance(value, dict):
            for k in sorted(value):
                p = path + '/' + pointer_part(k)
                if variables and len(k.encode('utf-8')) > 4096:
                    add(p, 'meta-size', 'error', 'internal/validators/submission_size.go validateSubmissionSize', 'variable key is too large')
                walk(value[k], p, k == 'variables')
        elif isinstance(value, list):
            for i, item in enumerate(value):
                walk(item, path + '/' + str(i))
    for key in ('packages', 'remotes'):
        if key in doc:
            walk(doc[key], '/' + key)
    if '_meta' in doc:
        meta = doc['_meta']
        if not isinstance(meta, dict):
            add('/_meta', 'meta-size', 'error', 'internal/validators/validators.go validatePublisherExtensions', 'must be an object')
        else:
            for key in sorted(meta):
                ptr = '/_meta/' + pointer_part(key)
                if key != 'io.modelcontextprotocol.registry/publisher-provided':
                    add(ptr, 'meta-size', 'warning', 'internal/validators/validators.go validatePublisherExtensions', 'key will be silently dropped on publish')
                elif not isinstance(meta[key], dict) or size(meta[key]) > 4096:
                    add(ptr, 'meta-size', 'error', 'internal/validators/validators.go validatePublisherExtensions', 'publisher metadata must be an object of at most 4096 bytes')
    description = doc.get('description')
    if not isinstance(description, str) or not 1 <= len(description) <= 100:
        add('/description', 'meta-size', 'error', 'internal/validators/schemas/2025-12-11.json ServerDetail.properties.description', 'invalid description')
    from .fields import check_fields
    check_fields(doc, add)
    from .packages import check_packages
    from .transport import check_transports
    check_packages(doc, sidecars or {}, add)
    check_transports(doc, add)
    return findings
