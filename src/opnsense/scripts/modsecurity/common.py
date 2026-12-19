#!/usr/local/bin/python3
#-
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-modsecurity (https://github.com/AbdelmonemAwad/os-modsecurity). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
#
"""What the Web Application Firewall's scripts share: where its files are, its settings read straight
out of config.xml by element name (models/OPNsense/ModSecurity/ModSecurity.xml - the names here are
not free), the web GUI's listeners, and the checks a site passes before Apache is given it.

config.xml is read as OPNsense's own reader reads it (Config::loadFromStream): under a shared lock, and
once more after waiting for the writer when what was read does not parse. Nothing here writes but
write_file() and write_json(), each a whole file written beside its place and renamed over it.

The checks are the model's (ModSecurity.php, library OPNsense\\ModSecurity\\Site and WebGui), made again
here because config.xml can hold what no Save checked - a restore, a hand edit: a site that fails one is
left out of Apache's configuration and named, and never written into it.
"""

import ipaddress
import json
import os
import re
import tempfile
import xml.etree.ElementTree as ET

try:
    import fcntl
except ImportError:                                 # not on a firewall: the tests' machines
    fcntl = None

CONFIG = '/conf/config.xml'

# What Apache reads, the plugin's own and never the package's (apache24 keeps its own in
# /usr/local/etc/apache24, ap24-mod_security its samples in /usr/local/etc/modsecurity): the
# configuration setup.py writes, the certificates it exports from System: Trust, the Core Rule Set.
ETC = '/usr/local/etc/os-modsecurity'
CRS = ETC + '/crs'
# What the plugin keeps of its own: the last Apply - root's alone.
STATE = '/var/db/os-modsecurity'
# ModSecurity's temporary and data files, written by Apache's children, which run as www.
WORK = '/var/tmp/os-modsecurity'
# The audit log's day files (JSON, settled point 7a), and Apache's error log's beside them: each written by
# Apache through rotatelogs (httpd.conf, modsecurity.conf), a file a day.
LOGS = '/var/log/modsecurity'
# Apache's runtime files - its TLS session cache, its locks - and its pid file.
RUN = '/var/run/modsecurity'
PIDFILE = '/var/run/modsecurity.pid'
SHARE = '/usr/local/share/os-modsecurity'

# apache24 and ap24-mod_security, OPNsense's own packages (settled point 1). The module's path is
# looked for in both places it may be: libexec/apache24, where Apache's modules are, and lib, where
# the package put it on the second XGS 3300 (phase 0's lab, 2026-11-20).
HTTPD = '/usr/local/sbin/httpd'
ROTATELOGS = '/usr/local/sbin/rotatelogs'
MODULES = '/usr/local/libexec/apache24'
SECURITY2 = ('/usr/local/libexec/apache24/mod_security2.so', '/usr/local/lib/mod_security2.so')
# The CA bundle an HTTPS backend's certificate is checked against: the trust store OPNsense keeps.
TRUST = '/usr/local/etc/ssl/cert.pem'
RC = '/usr/local/etc/rc.d/modsecurity'
CONFIGCTL = '/usr/local/sbin/configctl'

PROJECT = '/usr/local/opnsense/scripts/xgs'     # os-xgs-npu's scripts: there when it is installed

# os-xgs-npu's own links, never a place to listen on: the inspector's port and the management link to
# the coprocessor. The model's InterfaceField leaves them out by the same pattern (ModSecurity.xml).
INTERNAL = re.compile(r'^(oxips|oxmgmt|mvmgmt)[0-9]+$')

# The ports where the model has no value yet: a site's own ports, as OPNsense's other proxies take them.
HTTP_PORT = 80
HTTPS_PORT = 443
# The Core Rule Set's lines a firewall may follow (the model's crs_line, settled point 4b): the 4.25 line,
# which receives its security fixes as backports with fewer changes to its rules, for a new firewall; or the
# newest release of 4.
CRS_LINE = '4.25'
CRS_LINES = ('4.25', '4')
# The paranoia levels the Core Rule Set has (settled point 6), and each site's first one.
PARANOIA = (1, 2, 3, 4)
# Detection only for a new site (settled point 5): its requests are inspected and logged, and passed.
MODES = {'detection': 'DetectionOnly', 'blocking': 'On'}
# A site is a few host names: Apache's ServerName and its aliases.
NAMES_MAX = 32

# The methods a site may be given (the model's site.methods), and those the Core Rule Set allows where none is
# set (its rule 901160, tx.allowed_methods): a site of these four needs no rule of its own for them. WebDAV's
# among them, for a backend that serves it.
METHODS = ('GET', 'HEAD', 'POST', 'OPTIONS', 'PUT', 'PATCH', 'DELETE', 'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY',
           'MOVE', 'LOCK', 'UNLOCK', 'REPORT')
CRS_METHODS = ('GET', 'HEAD', 'POST', 'OPTIONS')
# The request content types the Core Rule Set 4 allows where none is set (its rule 901162,
# tx.allowed_request_content_type): a site's further ones are added to these, never put in their place.
CRS_CONTENT_TYPES = ('application/x-www-form-urlencoded', 'multipart/form-data', 'multipart/related', 'text/xml',
                     'application/xml', 'application/soap+xml', 'application/json', 'application/cloudevents+json',
                     'application/cloudevents-batch+json')
CONTENT_TYPE = re.compile(r'[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}\Z')
CONTENT_TYPES_MAX = 32
# A site's own request body limits (ModSecurity's SecRequestBodyLimit and SecRequestBodyNoFilesLimit in its
# virtual hosts): with files in MiB, without in KiB. Empty: modsecurity.conf's, 12.5 MiB and 128 KiB.
BODY_DEFAULT = 13107200
BODY_NOFILES_DEFAULT = 131072
BODY_MAX_MIB = 1024
BODY_NOFILES_MAX_KIB = 1048576

# The exclusions (the model's exclusions.exclusion): rule ids or ranges of them, each taken away from a site's
# requests - all of them, or only those under a path, or only for one parameter, cookie or header of them.
# Never the Core Rule Set's own start, its anomaly scores' evaluation and its reports - taking one away would
# turn a site's Blocking off whatever its findings - nor this plugin's own rules.
RULE_ID = re.compile(r'([0-9]{1,7})(?:-([0-9]{1,7}))?\Z')
PROTECTED = ((901000, 901999), (949000, 949999), (959000, 959999), (980000, 980999), (18000, 19999))
RULES_MAX = 50
PATH = re.compile(r'/[A-Za-z0-9._~%/-]{0,255}\Z')
TARGET = re.compile(r'[A-Za-z0-9_.\[\]-]{1,128}\Z')
# The collections a target is of, as ModSecurity names them.
TARGETS = {'args': 'ARGS', 'cookie': 'REQUEST_COOKIES', 'header': 'REQUEST_HEADERS'}

LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
NAME = re.compile(r'(?:\*\.)?(?:' + LABEL + r'\.)*' + LABEL + r'\Z')
UUID = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z')
REFID = re.compile(r'[A-Za-z0-9._-]{1,64}\Z')
# A backend: http or https, a host name, an IPv4 address or an IPv6 one in brackets, a port, a path -
# nothing Apache's ProxyPass could read as a second argument, no user, no query, no fragment.
BACKEND = re.compile(r'(https?)://(\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9.-]{1,253})(?::([0-9]{1,5}))?'
                     r'(/[A-Za-z0-9._~%/-]*)?\Z')


def read_root(path=None):
    """config.xml's root, read under a shared lock, and once more after waiting for a writer when what
    was read does not parse. Opened read-only."""
    with open(path or CONFIG, 'rb') as handle:
        failure = None
        for wait in (False, True):
            locked = False
            if fcntl is not None:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_SH | (0 if wait else fcntl.LOCK_NB))
                    locked = True
                except OSError:
                    pass
            try:
                handle.seek(0)
                data = handle.read()
            finally:
                if locked:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            try:
                return ET.fromstring(data)
            except ET.ParseError as exc:
                failure = exc
        # a ValueError, which every caller takes as config.xml not read (ParseError is a SyntaxError)
        raise ValueError('config.xml does not parse: %s' % failure) from failure


def text(node, tag, default=''):
    if node is None:
        return default
    found = node.findtext(tag)
    return default if found is None else found.strip()


def port(node, tag, default):
    """A port from the model: the default where the element is absent (the model never saved), None
    where it is empty (no listener of that kind), or a number from 1 to 65535; anything else None."""
    if node is None or node.find(tag) is None:
        return default
    value = text(node, tag)
    if not re.fullmatch(r'[0-9]{1,5}', value):
        return None
    number = int(value)
    return number if 1 <= number <= 65535 else None


def name_ok(name):
    """A host name a site may have, written as it is kept: lower case, no dot at its end. A wildcard
    only as the whole first label (*.example.com), never an IP address (the model's IpAllowed N)."""
    if not isinstance(name, str) or len(name) > 253 or not NAME.match(name):
        return False
    try:
        ipaddress.ip_address(name)
        return False
    except ValueError:
        return True


def names(raw):
    """The host names of a site as the model keeps them - a comma-separated list - lower case, the dot
    at an end taken off, each once, in their order."""
    out = []
    for item in (raw or '').split(','):
        item = item.strip().lower().rstrip('.')
        if item and item not in out:
            out.append(item)
    return out


def covers(wildcard, name):
    """Whether the wildcard *.d takes the name: Apache's ServerAlias matches * with any run of
    characters, dots too, so *.example.com takes a.b.example.com - and a wildcard below it,
    *.shop.example.com, whose every name it takes. Never example.com itself."""
    if not wildcard.startswith('*.') or wildcard == name:
        return False
    bare = name[2:] if name.startswith('*.') else name
    return bare.endswith(wildcard[1:])


def backend(raw):
    """A site's backend, as Apache is given it: {'url', 'scheme', 'host', 'port', 'tls'}, its path
    ending in '/', or None when it is no URL Apache may proxy to."""
    found = BACKEND.match((raw or '').strip())
    if not found:
        return None
    scheme, host, digits, path = found.group(1), found.group(2), found.group(3), found.group(4) or '/'
    if host.startswith('['):
        try:
            if ipaddress.ip_address(host[1:-1]).version != 6:
                return None
        except ValueError:
            return None
    else:
        try:
            if ipaddress.ip_address(host).version != 4:
                return None
        except ValueError:
            # a name - not digits and dots, which would be an IPv4 address that is not one
            if not re.fullmatch(r'(?:' + LABEL + r'\.)*' + LABEL, host.lower()) or re.fullmatch(r'[0-9.]+', host):
                return None
        host = host.lower()
    number = None
    if digits is not None:
        number = int(digits)
        if not 1 <= number <= 65535:
            return None
    if not path.endswith('/'):
        path += '/'
    if '//' in path or '/../' in path or '/./' in path:
        return None
    url = '%s://%s%s%s' % (scheme, host, ':%d' % number if number else '', path)
    return {'url': url, 'scheme': scheme, 'host': host, 'port': number, 'tls': scheme == 'https'}


def general(root):
    """The plugin's own settings: {'read', 'enabled', 'interfaces', 'http_port', 'https_port', 'crs_line',
    'crs_auto'}. With no plugin settings in config.xml yet: off, every address, ports 80 and 443, the Core Rule
    Set's 4.25 line followed by itself."""
    node = root.find('OPNsense/ModSecurity/general') if root is not None else None
    line = text(node, 'crs_line', CRS_LINE)
    return {
        'crs_line': line if line in CRS_LINES else CRS_LINE,
        'crs_auto': text(node, 'crs_auto', '1') == '1',
        'read': root is not None,
        'enabled': text(node, 'enabled', '0') == '1',
        'interfaces': [k for k in (x.strip() for x in text(node, 'interfaces').split(',')) if k],
        'http_port': port(node, 'http_port', HTTP_PORT),
        'https_port': port(node, 'https_port', HTTPS_PORT),
    }


def bounded(node, tag, most):
    """A number from 1 to most from the model, or None where it is empty, absent or none."""
    value = text(node, tag)
    if not re.fullmatch(r'[0-9]{1,7}', value) or not 1 <= int(value) <= most:
        return None
    return int(value)


def methods(raw):
    """A site's methods as the model keeps them - a comma-separated list - those the model has, in METHODS'
    order; the Core Rule Set's four where none is."""
    given = {m.strip().upper() for m in (raw or '').split(',')}
    found = [m for m in METHODS if m in given]
    return found or list(CRS_METHODS)


def content_types(raw):
    """A site's further request content types, lower case, each once, those the Core Rule Set allows
    already left out; None where one is not a content type."""
    out = []
    for item in (raw or '').split(','):
        item = item.strip().lower()
        if not item:
            continue
        if not CONTENT_TYPE.match(item):
            return None
        if item not in out and item not in CRS_CONTENT_TYPES:
            out.append(item)
    return out


def protected(first, last):
    """Whether ids first to last meet a rule never to be taken away (PROTECTED)."""
    return any(first <= high and low <= last for low, high in PROTECTED)


def rule_ids(raw):
    """[(first, last)] of an exclusion's rule ids - a comma-separated list of ids and ranges, 942100 or
    942100-942999 - each once, in their order; None where one is no id, a range runs backwards, one meets
    PROTECTED, there is none or there are more than RULES_MAX."""
    out = []
    for item in (raw or '').split(','):
        item = item.strip()
        if not item:
            continue
        found = RULE_ID.match(item)
        if not found:
            return None
        first = int(found.group(1))
        last = int(found.group(2)) if found.group(2) else first
        if first < 1 or last < first or protected(first, last):
            return None
        if (first, last) not in out:
            out.append((first, last))
    return out if 0 < len(out) <= RULES_MAX else None


def sites(root):
    """Each site of the Sites tab in config.xml's order, as it is written there: {'uuid', 'enabled',
    'description', 'names', 'backend' (the text), 'certificate', 'mode', 'paranoia', 'verify', 'methods',
    'content_types' (the further ones; None where one is not a content type), 'body_limit' (MiB) and
    'body_nofiles' (KiB), None for modsecurity.conf's}. A mode or a paranoia level the model does not have is
    taken as its first one: detection only, level 1."""
    out = []
    parent = root.find('OPNsense/ModSecurity/sites') if root is not None else None
    for node in (parent.findall('site') if parent is not None else []):
        mode = text(node, 'mode', 'detection')
        level = text(node, 'paranoia', '1')
        out.append({
            'uuid': node.get('uuid', ''),
            'enabled': text(node, 'enabled', '1') == '1',
            'description': text(node, 'description'),
            'names': names(text(node, 'hostnames')),
            'backend': text(node, 'backend'),
            'certificate': text(node, 'certificate'),
            'mode': mode if mode in MODES else 'detection',
            'paranoia': int(level) if level in ('1', '2', '3', '4') else 1,
            'verify': text(node, 'verify', '1') != '0',
            'methods': methods(text(node, 'methods', ','.join(CRS_METHODS))),
            'content_types': content_types(text(node, 'content_types')),
            'body_limit': bounded(node, 'body_limit', BODY_MAX_MIB),
            'body_nofiles': bounded(node, 'body_nofiles', BODY_NOFILES_MAX_KIB),
        })
    return out


def body_limits(site):
    """(with files, without) in bytes: a site's own, or modsecurity.conf's."""
    files = site['body_limit'] * 1048576 if site.get('body_limit') else BODY_DEFAULT
    nofiles = site['body_nofiles'] * 1024 if site.get('body_nofiles') else BODY_NOFILES_DEFAULT
    return files, nofiles


def exclusions(root):
    """Each exclusion of the Exclusions tab in config.xml's order: {'uuid', 'enabled', 'description', 'site'
    (its site's uuid), 'rules' (the text), 'path', 'target_type', 'target'}."""
    out = []
    parent = root.find('OPNsense/ModSecurity/exclusions') if root is not None else None
    for node in (parent.findall('exclusion') if parent is not None else []):
        kind = text(node, 'target_type', 'args')
        out.append({
            'uuid': node.get('uuid', ''),
            'enabled': text(node, 'enabled', '1') == '1',
            'description': text(node, 'description'),
            'site': text(node, 'site'),
            'rules': text(node, 'rules'),
            'path': text(node, 'path'),
            'target_type': kind if kind in TARGETS else 'args',
            'target': text(node, 'target'),
        })
    return out


def check_exclusions(usable, entries, sites=()):
    """The exclusions Apache is given and those it is not: (usable, skipped). Each usable one gains 'ids'
    (rule_ids()) and 'names' (its site's). Disabled ones are in neither; each skipped one is named with a
    reason: site (its site disabled or not published, named by sites, the Sites tab's), rules (no id, a range
    backwards, more than RULES_MAX, or one of PROTECTED), path (no path from /), target (no name of a
    parameter, a cookie or a header), range (a range with a target: ModSecurity takes a target off one rule
    at a time)."""
    published = {s['uuid']: s for s in usable}
    known = {s['uuid']: s for s in sites}
    good, skipped = [], []
    for item in entries:
        if not item['enabled']:
            continue
        if item['site'] not in published:
            # enabled and saved, yet its site gives Apache nothing to exclude it from: said, not dropped unseen
            skipped.append({'uuid': item['uuid'], 'description': item['description'],
                            'names': known[item['site']]['names'] if item['site'] in known else [],
                            'reason': 'site'})
            continue
        reason = ''
        ids = rule_ids(item['rules'])
        if ids is None:
            reason = 'rules'
        elif item['path'] and not PATH.match(item['path']):
            reason = 'path'
        elif item['target'] and not TARGET.match(item['target']):
            reason = 'target'
        elif item['target'] and any(first != last for first, last in ids):
            reason = 'range'
        if reason:
            skipped.append({'uuid': item['uuid'], 'description': item['description'],
                            'names': published[item['site']]['names'], 'reason': reason})
            continue
        good.append(dict(item, ids=ids, names=published[item['site']]['names']))
    return good, skipped


def assigned(root):
    """The interfaces OPNsense has assigned, by key: {'descr', 'device', 'enabled'} - os-xgs-npu's own
    links left out."""
    out = {}
    parent = root.find('interfaces') if root is not None else None
    for node in (list(parent) if parent is not None else []):
        device = text(node, 'if')
        if INTERNAL.match(device):
            continue
        enable = node.find('enable')
        out[node.tag] = {'descr': text(node, 'descr') or node.tag.upper(), 'device': device,
                         'enabled': enable is not None and (enable.text or '').strip() != '0'}
    return out


def webgui(root):
    """Where the web GUI listens, as plugins.inc.d/webgui.inc binds it: its port - 443 for HTTPS, 80 for
    HTTP where none is set - and 80 for its redirect to HTTPS unless that is turned off; on every address,
    or on its Listen interfaces' addresses and the loopback's. {'ports', 'interfaces', 'protocol'}."""
    node = root.find('system/webgui') if root is not None else None
    protocol = text(node, 'protocol', 'https') or 'https'
    given = text(node, 'port')
    ports = set()
    if re.fullmatch(r'[0-9]{1,5}', given) and 1 <= int(given) <= 65535:
        ports.add(int(given))
    else:
        ports.add(443 if protocol == 'https' else 80)
    if protocol == 'https' and (node is None or node.find('disablehttpredirect') is None):
        ports.add(80)
    listen = [k for k in (x.strip() for x in text(node, 'interfaces').split(',')) if k]
    return {'ports': sorted(ports), 'interfaces': listen, 'protocol': protocol}


def gui_conflicts(gui, ports, interfaces):
    """The ports the web GUI holds where the plugin would listen (settled point 8a: refused, never
    moved): [{'port', 'interfaces'}], 'interfaces' the GUI's Listen interfaces, [] for every address.
    A GUI on every address holds its port everywhere; one bound to its Listen interfaces holds it there
    and on the loopback, which the plugin listening on every address takes too."""
    out = []
    for number in sorted({p for p in ports if p}):
        if number not in gui['ports']:
            continue
        if not gui['interfaces'] or not interfaces or set(gui['interfaces']) & set(interfaces):
            out.append({'port': number, 'interfaces': list(gui['interfaces'])})
    return out


def certificate(root, refid):
    """A certificate of System: Trust by its refid, as Apache is given it: {'crt': the certificate and
    the chain of its authorities, PEM; 'key': its private key, PEM; 'descr'} - or None when there is
    no such certificate or it has no private key."""
    import base64
    if root is None or not REFID.match(refid or ''):
        return None
    for node in root.findall('cert'):
        if text(node, 'refid') != refid:
            continue
        try:
            crt = base64.b64decode(text(node, 'crt'), validate=False).decode('ascii')
            key = base64.b64decode(text(node, 'prv'), validate=False).decode('ascii')
        except (ValueError, UnicodeDecodeError):
            return None
        if 'BEGIN CERTIFICATE' not in crt or 'PRIVATE KEY' not in key:
            return None
        chain, seen, caref = [], set(), text(node, 'caref')
        while caref and caref not in seen:
            seen.add(caref)
            ca = next((c for c in root.findall('ca') if text(c, 'refid') == caref), None)
            if ca is None:
                break
            try:
                pem = base64.b64decode(text(ca, 'crt'), validate=False).decode('ascii')
            except (ValueError, UnicodeDecodeError):
                break
            if 'BEGIN CERTIFICATE' in pem:
                chain.append(pem)
            caref = text(ca, 'caref')
        clean = [clean_pem(p) for p in [crt] + chain]
        return {'crt': ''.join(clean), 'key': clean_pem(key), 'descr': text(node, 'descr')}
    return None


def clean_pem(pem):
    """A PEM text with one line ending a line and no empty line, as Store::cleanCert() writes it."""
    return ''.join(line + '\n' for line in pem.replace('\r', '').split('\n') if line.strip())


def check_sites(conf, entries, root=None):
    """The sites Apache is given and those it is not: (usable, skipped). Each usable one gains
    'parsed' (its backend) and 'tls' (has a certificate); each skipped one is named with a reason: its
    names (none a host name), duplicate (a name another site has), covered (a name another site's
    wildcard takes), backend, certificate (not in System: Trust, or without its private key), nohttps
    (a certificate, and Settings has no HTTPS port), nohttp (none, and no HTTP port), types (a further
    content type that is none, or more than CONTENT_TYPES_MAX), body (a limit without files above the one with
    them). Disabled sites
    are in neither. Earlier sites keep their names: the one that comes later is left out."""
    usable, skipped, taken = [], [], {}

    def skip(site, reason, detail=''):
        skipped.append({'uuid': site['uuid'], 'description': site['description'], 'names': site['names'],
                        'reason': reason, 'detail': detail})

    for site in entries:
        if not site['enabled']:
            continue
        good = [n for n in site['names'] if name_ok(n)]
        if not good or len(good) != len(site['names']) or len(good) > NAMES_MAX or not UUID.match(site['uuid']):
            skip(site, 'names', ', '.join(n for n in site['names'] if not name_ok(n)))
            continue
        clash = next(((n, taken[n]) for n in good if n in taken), None)
        if clash:
            skip(site, 'duplicate', clash[0])
            continue
        over = next((n for n in good for w in taken if covers(w, n) or covers(n, w)), None)
        if over:
            skip(site, 'covered', over)
            continue
        parsed = backend(site['backend'])
        if parsed is None:
            skip(site, 'backend', site['backend'])
            continue
        tls = bool(site['certificate'])
        if tls and certificate(root, site['certificate']) is None:
            skip(site, 'certificate', site['certificate'])
            continue
        if tls and not conf['https_port']:
            skip(site, 'nohttps')
            continue
        if not tls and not conf['http_port']:
            skip(site, 'nohttp')
            continue
        if site.get('content_types', []) is None or len(site.get('content_types') or []) > CONTENT_TYPES_MAX:
            skip(site, 'types')
            continue
        files, nofiles = body_limits(site)
        if nofiles > files:
            skip(site, 'body')
            continue
        for n in good:
            taken[n] = site['uuid']
        usable.append(dict(site, names=good, parsed=parsed, tls=tls))
    return usable, skipped


def server_name_rx(entries):
    """A PCRE that matches exactly the host names given, as Apache matches a ServerName or ServerAlias:
    case aside, each name whole, * of a wildcard any run of characters."""
    parts = []
    for name in entries:
        if name.startswith('*.'):
            parts.append('.+' + re.escape(name[1:]).replace('\\-', '-'))
        else:
            parts.append(re.escape(name).replace('\\-', '-'))
    return '^(?:%s)$' % '|'.join(parts)


def xgs():
    """Whether os-xgs-npu is installed: then this is an XGS appliance, and the page says where the
    sites' traffic is carried."""
    return os.path.isdir(PROJECT)


def write_file(path, data, mode=0o644):
    """A whole file, written beside its place and renamed over it: a reader never sees half of it."""
    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix='.' + os.path.basename(path) + '.')
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data.encode('utf-8') if isinstance(data, str) else data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_json(path, value, mode=0o640):
    write_file(path, json.dumps(value, sort_keys=True) + '\n', mode)


def read_json(path):
    try:
        with open(path, encoding='utf-8') as handle:
            found = json.load(handle)
        return found if isinstance(found, dict) else {}
    except (OSError, ValueError):
        return {}
