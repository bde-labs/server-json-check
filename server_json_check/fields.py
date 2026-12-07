from __future__ import annotations

import re
from urllib.parse import urlsplit


def check_fields(doc, add):
    source = 'internal/validators/validators.go'
    def error(ptr, message, function):
        add(ptr, 'meta-size', 'error', source + ' ' + function, message)
    def https(value):
        if not isinstance(value, str) or any(c in value for c in '\"\'< >\t\n\r'):
            return False
        try:
            url = urlsplit(value)
            return url.scheme == 'https' and bool(url.hostname)
        except ValueError:
            return False
    if 'title' in doc and (not isinstance(doc['title'], str) or not 1 <= len(doc['title']) <= 100 or not doc['title'].strip()):
        error('/title', 'invalid title', 'validateTitle')
    if 'websiteUrl' in doc and not https(doc['websiteUrl']):
        error('/websiteUrl', 'invalid website URL', 'validateWebsiteURL')
    if 'icons' in doc:
        icons = doc['icons']
        if not isinstance(icons, list):
            error('/icons', 'icons must be an array', 'validateIcons')
        else:
            for i, icon in enumerate(icons):
                ptr = '/icons/' + str(i)
                if not isinstance(icon, dict):
                    error(ptr, 'icon must be an object', 'validateIcons')
                    continue
                src = icon.get('src')
                if not https(src) or len(src) > 255:
                    error(ptr + '/src', 'invalid icon URL', 'validateIcons')
                if 'mimeType' in icon and icon['mimeType'] not in ('image/png', 'image/jpeg', 'image/jpg', 'image/svg+xml', 'image/webp'):
                    error(ptr + '/mimeType', 'invalid icon MIME type', 'validateIcons')
                if 'theme' in icon and icon['theme'] not in ('light', 'dark'):
                    error(ptr + '/theme', 'invalid icon theme', 'validateIcons')
                if 'sizes' in icon and (not isinstance(icon['sizes'], list) or any(not isinstance(x, str) or not re.fullmatch(r'(?:[0-9]+x[0-9]+|any)', x) for x in icon['sizes'])):
                    error(ptr + '/sizes', 'invalid icon sizes', 'validateIcons')
    if 'repository' in doc:
        repo = doc['repository']
        if not isinstance(repo, dict):
            error('/repository', 'repository must be an object', 'validateRepository')
            return
        url = repo.get('url')
        valid = isinstance(url, str) and (re.fullmatch(r'https?://(?:www\.)?github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/?', url) or (re.fullmatch(r'https?://(?:www\.)?gitlab\.com/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+/?', url) and '/-/' not in url + '/'))
        if not valid:
            error('/repository/url', 'invalid repository URL', 'validateRepository')
        if repo.get('source') not in ('github', 'gitlab'):
            error('/repository/source', 'invalid repository source', 'validateRepository')
        if 'subfolder' in repo:
            sub = repo['subfolder']
            if not isinstance(sub, str) or (sub and (not re.fullmatch(r'[A-Za-z0-9._/-]+', sub) or sub.startswith('/') or sub.endswith('/') or '//' in sub or any(part in ('.', '..') for part in sub.split('/')))):
                error('/repository/subfolder', 'invalid subfolder', 'validateRepository')
