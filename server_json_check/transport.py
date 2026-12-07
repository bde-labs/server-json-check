from __future__ import annotations

import ipaddress
import itertools
import re
from urllib.parse import urlsplit

NETWORKS = tuple(ipaddress.ip_network(s) for s in ('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.168.0.0/16', '198.18.0.0/15', '224.0.0.0/4', '240.0.0.0/4', '34.118.224.0/20', '::/128', '::1/128', '::/96', '::ffff:0:0:0/96', '64:ff9b::/96', '64:ff9b:1::/48', '100::/64', '2001::/32', '2002::/16', 'fc00::/7', 'fe80::/10', 'fec0::/10', 'ff00::/8'))


def blocked_ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in NETWORKS)


def blocked_host(host):
    host = host.lower().removesuffix('.')
    if '%' in host or not host or host.endswith('.') or '..' in host:
        return True
    try:
        ipaddress.ip_address(host)
        return blocked_ip(host)
    except ValueError:
        pass
    labels = host.split('.')
    if len(labels) < 2 or not re.fullmatch(r'[a-z][a-z0-9-]*[a-z0-9]|[a-z]', labels[-1]):
        return True
    if all(re.fullmatch(r'(?:[0-9]+|0x[0-9a-f]+)', label) for label in labels):
        return True
    if any(host == s or host.endswith('.' + s) for s in ('localhost', 'internal', 'local', 'home.arpa', 'localtest.me', 'lvh.me', 'vcap.me')):
        return True
    if any(host.endswith('.' + s) for s in ('nip.io', 'sslip.io', 'xip.io', 'traefik.me')):
        for i in range(len(labels) - 3):
            if blocked_ip('.'.join(labels[i:i+4])):
                return True
        for label in labels[:-2]:
            bits = label.split('-')
            for i in range(len(bits) - 3):
                if blocked_ip('.'.join(bits[i:i+4])):
                    return True
            for bit in bits:
                if re.fullmatch(r'[0-9a-f]{8}', bit) and blocked_ip(str(ipaddress.IPv4Address(int(bit, 16)))):
                    return True
            if not label.startswith('xn--'):
                for i in range(len(label)):
                    if (i == 0 or label[i-1] == '-') and blocked_ip(label[i:].replace('-', ':')):
                        return True
    return False


def check_transports(doc, add):
    source = 'internal/validators/validators.go validatePackageTransport'
    def error(ptr, message, src=source):
        add(ptr, 'transports-and-remotes', 'error', src, message)
    def variables(url):
        return re.findall(r'\{([^{}]+)\}', url)
    def clean_url(url, remote=False):
        if not isinstance(url, str) or not url or any(ord(c) <= 32 or ord(c) == 127 or c.isspace() for c in url):
            return False
        try:
            parsed = urlsplit(url)
            return parsed.scheme in (('https',) if remote else ('http', 'https')) and bool(parsed.hostname) and (not remote or ('@' not in parsed.netloc and '\\' not in url))
        except ValueError:
            return False
    packages = doc.get('packages', [])
    if isinstance(packages, list):
        for i, p in enumerate(packages):
            if not isinstance(p, dict):
                continue
            ptr = '/packages/' + str(i)
            available = set()
            for field in ('environmentVariables', 'runtimeArguments', 'packageArguments'):
                items = p.get(field, [])
                if not isinstance(items, list):
                    error(ptr + '/' + field, 'must be an array')
                    continue
                for j, item in enumerate(items):
                    ap = ptr + '/' + field + '/' + str(j)
                    if not isinstance(item, dict):
                        error(ap, 'must be an object')
                        continue
                    for key in ('name', 'valueHint'):
                        if isinstance(item.get(key), str):
                            available.add(item[key])
                    if field == 'environmentVariables':
                        continue
                    typ = item.get('type')
                    if typ == 'named':
                        name = item.get('name')
                        if not isinstance(name, str) or not name or any(c in name for c in '<> $'):
                            error(ap + '/name', 'invalid named argument')
                        elif any(isinstance(item.get(k), str) and item[k] and item[k].startswith(name) for k in ('value', 'default')):
                            error(ap, 'argument value starts with its name')
                    elif typ == 'positional':
                        if not isinstance(item.get('value'), str) and not (isinstance(item.get('valueHint'), str) and item['valueHint']):
                            error(ap, 'positional argument needs a value or hint')
                    else:
                        error(ap + '/type', 'invalid argument type')
            transport = p.get('transport')
            tp = ptr + '/transport'
            if not isinstance(transport, dict):
                error(tp, 'transport must be an object')
                continue
            typ, url = transport.get('type'), transport.get('url', '')
            if typ == 'stdio':
                if url != '':
                    error(tp + '/url', 'stdio cannot have a URL')
            elif typ in ('streamable-http', 'sse'):
                if not isinstance(url, str):
                    error(tp + '/url', 'invalid URL')
                    continue
                def substitute(match):
                    name = match.group(1)
                    return {'host': 'example.com', 'port': '8080', 'path': 'api', 'protocol': 'http', 'scheme': 'http'}.get(name, '8080' if match.start() and url[match.start()-1] == ':' else 'placeholder')
                if (
                    any(ord(c) <= 32 or ord(c) == 127 or c.isspace() for c in url)
                    or not clean_url(re.sub(r'\{([^{}]+)\}', substitute, url))
                    or any(v not in available for v in variables(url))
                ):
                    error(tp + '/url', 'invalid URL or undefined variable')
            else:
                error(tp + '/type', 'invalid transport type')
    remotes = doc.get('remotes', [])
    if not isinstance(remotes, list):
        error('/remotes', 'remotes must be an array')
        return
    hosts = set()
    for i, remote in enumerate(remotes):
        ptr = '/remotes/' + str(i)
        if not isinstance(remote, dict):
            error(ptr, 'remote must be an object')
            continue
        if remote.get('type') not in ('streamable-http', 'sse'):
            error(ptr + '/type', 'invalid remote type')
        url = remote.get('url')
        varmap = remote.get('variables', {})
        if not isinstance(varmap, dict):
            error(ptr + '/variables', 'variables must be an object')
            varmap = {}
        if not isinstance(url, str):
            error(ptr + '/url', 'invalid remote URL')
            continue
        if any(ord(c) <= 32 or ord(c) == 127 or c.isspace() for c in url):
            error(ptr + '/url', 'invalid remote URL', 'internal/validators/remote_url.go; internal/validators/validators.go validateRemoteTransport')
        refs = variables(url)
        if any(v not in varmap for v in refs):
            error(ptr + '/url', 'undefined URL variable')
        authority = re.match(r'(?:[^/?#{]|\{[^{}]+\})*', url.split('://', 1)[-1]).group(0)
        pure = bool(re.fullmatch(r'\{[^{}]+\}', authority))
        auth_vars = list(dict.fromkeys(variables(authority)))
        base_candidate = re.sub(r'\{[^{}]+\}', 'example.com' if pure else 'placeholder', url)
        candidates = [(base_candidate, False, True)]
        if refs and not pure and auth_vars:
            static_host = re.sub(r'\{[^{}]+\}', '', authority).split(':', 1)[0].strip('.')
            if static_host and blocked_host(static_host):
                error(ptr + '/url', 'static remote authority is not allowed', 'internal/validators/remote_url.go; internal/validators/validators.go validateRemoteTransport')
        var_options = []
        has_concrete_var = False
        for var in auth_vars:
            val = varmap.get(var, {})
            if not isinstance(val, dict):
                error(ptr + '/variables/' + var.replace('~', '~0').replace('/', '~1'), 'variable must be an object')
                var_options.append([('example.com' if pure else 'placeholder', False)])
                continue
            choices = val.get('choices', [])
            values = [(val.get('value'), False), (val.get('default'), pure)]
            if isinstance(choices, list):
                values.extend((v, False) for v in choices)
            opts = {}
            for v, relaxed in values:
                if not isinstance(v, str):
                    continue
                if any(x in v for x in ('://', '@', '\\')):
                    error(ptr + '/url', 'unsafe authority variable', 'internal/validators/remote_url.go; internal/validators/validators.go validateRemoteTransport')
                opts[v] = opts.get(v, True) and relaxed
            if opts:
                has_concrete_var = True
                var_options.append(list(opts.items()))
            else:
                var_options.append([('example.com' if pure else 'placeholder', False)])
        if auth_vars and has_concrete_var:
            combo_limit = 4096
            for idx, combo in enumerate(itertools.product(*var_options)):
                if idx >= combo_limit:
                    error('/remotes', 'too many remote hostnames', 'internal/validators/remote_url.go; internal/validators/validators.go validateRemoteTransport')
                    break
                binding = {var: val for var, (val, _) in zip(auth_vars, combo)}
                relaxed = all(flag for _, flag in combo)
                candidate = re.sub(r'\{([^{}]+)\}', lambda m: binding.get(m.group(1), 'placeholder'), url)
                candidates.append((candidate, relaxed, False))
        for candidate, relaxed, is_base in candidates:
            if not clean_url(candidate, True):
                error(ptr + '/url', 'invalid remote URL', 'internal/validators/remote_url.go; internal/validators/validators.go validateRemoteTransport')
                continue
            if relaxed:
                continue
            try:
                host = urlsplit(candidate).hostname
                if blocked_host(host):
                    error(ptr + '/url', 'remote host is not allowed', 'internal/validators/remote_url.go; internal/validators/validators.go validateRemoteTransport')
                elif not auth_vars or not is_base:
                    try:
                        ipaddress.ip_address(host)
                    except ValueError:
                        hosts.add(host.lower().rstrip('.'))
            except ValueError:
                error(ptr + '/url', 'invalid remote host', 'internal/validators/remote_url.go; internal/validators/validators.go validateRemoteTransport')
    if len(hosts) > 32:
        error('/remotes', 'too many remote hostnames', 'internal/validators/remote_url.go; internal/validators/validators.go validateRemoteTransport')
