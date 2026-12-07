from __future__ import annotations

import json
import re
import sys

from .rules import lint

USAGE = 'usage: python3 -m server_json_check [--json] [--login VALUE] [--npm PATH] [--pypi-readme PATH] [--oci-labels PATH] SERVER.json'


def parse_args(args):
    options = {}
    paths = []
    parsing = True
    i = 0
    while i < len(args):
        arg = args[i]
        if parsing and arg == '--':
            parsing = False
        elif parsing and arg in ('-h', '--help'):
            return None, None
        elif parsing and arg == '--json':
            options['json'] = True
        elif parsing and arg.startswith('--'):
            key, sep, value = arg.partition('=')
            if key not in ('--login', '--npm', '--pypi-readme', '--oci-labels') or key in options:
                raise ValueError('unknown or duplicate option: ' + key)
            if not sep:
                i += 1
                if i >= len(args) or args[i].startswith('-'):
                    raise ValueError('missing value for ' + key)
                value = args[i]
            if not value:
                raise ValueError('missing value for ' + key)
            if key == '--login':
                kind, separator, login_value = value.partition(':')
                label = r'[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?'
                valid = (kind in ('github', 'github-org-owner') and re.fullmatch(r'[A-Za-z0-9-]+', login_value)) or (kind == 'domain' and re.fullmatch(label + r'(?:\.' + label + r')+', login_value))
                if not separator or not valid:
                    raise ValueError('invalid login')
            options[key] = value
        elif parsing and arg.startswith('-'):
            raise ValueError('unknown option: ' + arg)
        else:
            paths.append(arg)
        i += 1
    if len(paths) != 1:
        raise ValueError('exactly one server file is required')
    return options, paths[0]


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def constant(value):
    raise ValueError('invalid JSON constant')


def read_json(path):
    with open(path, encoding='utf-8') as stream:
        data = json.loads(stream.read(), object_pairs_hook=pairs, parse_constant=constant)
    if not isinstance(data, dict):
        raise ValueError('JSON root must be an object')
    return data


def main(args):
    try:
        options, path = parse_args(args)
        if options is None:
            print(USAGE)
            return 0
        server = read_json(path)
        sidecars = {}
        for key in ('--npm', '--oci-labels'):
            if key in options:
                sidecars[key] = read_json(options[key])
        if '--oci-labels' in sidecars and not all(isinstance(v, str) for v in sidecars['--oci-labels'].values()):
            raise ValueError('OCI labels must be strings')
        if '--pypi-readme' in options:
            with open(options['--pypi-readme'], encoding='utf-8') as stream:
                sidecars['--pypi-readme'] = stream.read()
        findings = lint(server, options.get('--login'), sidecars)
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        print('error: ' + str(exc), file=sys.stderr)
        return 2
    counts = {s: sum(f['severity'] == s for f in findings) for s in ('error', 'warning', 'info')}
    if options.get('json'):
        print(json.dumps({'file': path, 'ok': counts['error'] == 0, 'counts': counts, 'findings': findings}, ensure_ascii=True))
    else:
        for f in findings:
            print('{}:{} {} {}: {}'.format(path, f['pointer'], f['check_id'], f['severity'], f['message']))
    return int(counts['error'] > 0)


def main_cli():
    """Console-script entry point: run main on the process arguments."""
    return main(sys.argv[1:])


if __name__ == '__main__':
    sys.exit(main_cli())
