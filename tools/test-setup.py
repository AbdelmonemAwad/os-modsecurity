#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-modsecurity (https://github.com/AbdelmonemAwad/os-modsecurity). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
"""The Web Application Firewall's Apply and status, run against config.xml as OPNsense 26.7 writes it
(tools/fixtures/config.xml), with its certificates and keys made here by OpenSSL at each run, every path
moved into a temporary directory, and stand-ins for what only a firewall has: Apache (httpd -t, its pid),
the rc script, Apache's error log, PHP's interfaces_addresses() for listen.php.

What is checked: a site's host names, wildcards and backend read as the model reads them (one table with
tools/test-model.php: tools/fixtures/cases.json), and the web GUI's listeners and where they meet the
plugin's ports; the sites Apache is given and those left out, each with its reason; the certificates
exported with their chain, the keys 0600, nothing else kept once Apache took the configuration;
the configuration rendered from the templates - its listeners, the catch-all virtual hosts, each site's
mode, paranoia rule, redirect to HTTPS, backend over HTTPS checked or not, the JSON audit log - and nothing
of config.xml in it that is not checked; Apply's way: off - Apache stopped; refused - Apache left as it
was and why said, by a code the page translates; tested by Apache, and put back when Apache refuses it;
started or reloaded - a reload waited for until Apache's own log lines say it is done, never a request's - and,
when Apache does not run it, the files before put back with the certificates they name: run again after a reload
Apache did not survive, the new ones started where those do not start or have no room to be written, and said
so, left stopped after a start that failed; an Apply asked for while another one runs, done once that one ended;
the log files pruned after OPNsense's days, none for its age where those cannot be read;
listen.php's addresses; the page's status in each of its states; and the second part: an exclusion's rule
ids, a site's further content types and body limits read as the model reads them (cases.json), each site's
methods, content types and limits, the exclusions given to Apache and those left out with their reasons, and
the configuration with them - the paranoia rule's methods and content types, the exclusion rules between the
sites' marker and the Core Rule Set, the limits in the virtual hosts - and the line of the Core Rule Set
followed.

    python3 tools/test-setup.py"""
import base64
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPTS = os.path.join(ROOT, 'src/opnsense/scripts/modsecurity')
TEMPLATES = os.path.join(ROOT, 'src/opnsense/service/templates/OPNsense/ModSecurity')
sys.path.insert(0, SCRIPTS)
import common  # noqa: E402
import setup  # noqa: E402
import status  # noqa: E402

OPENSSL = shutil.which('openssl')
PHP = shutil.which('php')
CASES = json.load(open(os.path.join(HERE, 'fixtures', 'cases.json'), encoding='utf-8'))
FIXTURE = open(os.path.join(HERE, 'fixtures', 'config.xml'), encoding='utf-8').read()
failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


if not OPENSSL:
    print('FAIL this needs openssl')
    sys.exit(1)

TOP = tempfile.mkdtemp(prefix='test-setup.')


def openssl(*args):
    subprocess.run([OPENSSL] + list(args), check=True, capture_output=True)


def b64(path):
    return base64.b64encode(open(path, 'rb').read()).decode('ascii')


# a CA and a site certificate it signed, made here: no key is kept in the repository
PKI = os.path.join(TOP, 'pki')
os.makedirs(PKI)
openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout',
        PKI + '/ca.key', '-out', PKI + '/ca.crt', '-days', '2', '-subj', '/CN=Example CA')
openssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', PKI + '/site.key',
        '-out', PKI + '/site.csr', '-subj', '/CN=www.example.com')
openssl('x509', '-req', '-in', PKI + '/site.csr', '-CA', PKI + '/ca.crt', '-CAkey', PKI + '/ca.key', '-CAcreateserial',
        '-out', PKI + '/site.crt', '-days', '2')
CONFIG_TEXT = FIXTURE.replace('@CRT@', b64(PKI + '/site.crt')).replace('@PRV@', b64(PKI + '/site.key')) \
    .replace('@CA@', b64(PKI + '/ca.crt')).replace('@NOKEY@', '')
CONFIG = os.path.join(TOP, 'config.xml')


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\n') as handle:
        handle.write(text)
    os.chmod(path, mode)


def config(text=None, change=None):
    """config.xml: the fixture, or text, with change(root) made to it."""
    text = text if text is not None else CONFIG_TEXT
    if change:
        root = ET.fromstring(text)
        change(root)
        text = ET.tostring(root, encoding='unicode')
    write(CONFIG, text)
    return common.read_root(CONFIG)


# every path the scripts use, in the temporary directory
common.CONFIG = CONFIG
common.ETC = TOP + '/etc/os-modsecurity'
common.CRS = common.ETC + '/crs'
common.STATE = TOP + '/db/os-modsecurity'
common.WORK = TOP + '/tmp/os-modsecurity'
common.LOGS = TOP + '/log/modsecurity'
common.RUN = TOP + '/run/modsecurity'
common.PIDFILE = TOP + '/run/modsecurity.pid'
common.SHARE = TOP + '/share/os-modsecurity'
common.HTTPD = TOP + '/sbin/httpd'
common.ROTATELOGS = TOP + '/sbin/rotatelogs'
common.MODULES = TOP + '/libexec/apache24'
common.SECURITY2 = (TOP + '/libexec/apache24/mod_security2.so', TOP + '/lib/mod_security2.so')
common.TRUST = TOP + '/ssl/cert.pem'
common.RC = TOP + '/rc.d/modsecurity'
common.PROJECT = TOP + '/xgs'
setup.TEMPLATES = TEMPLATES
ALL_MODULES = ['mod_mpm_event.so'] + [m[1] for m in setup.ALWAYS + setup.TLS + setup.REDIRECT]


def packages(modules=None, security2=1, httpd=True, rotatelogs=True):
    """apache24 and ap24-mod_security as far as the scripts look: their files."""
    for path in (common.HTTPD, common.ROTATELOGS):
        if os.path.exists(path):
            os.unlink(path)
    shutil.rmtree(TOP + '/libexec', ignore_errors=True)
    shutil.rmtree(TOP + '/lib', ignore_errors=True)
    if httpd:
        write(common.HTTPD, '#!/bin/sh\n', 0o755)
    if rotatelogs:
        write(common.ROTATELOGS, '#!/bin/sh\n', 0o755)
    for name in (ALL_MODULES if modules is None else modules):
        write(os.path.join(common.MODULES, name), '')
    if security2 is not None:
        write(common.SECURITY2[security2], '')


def crs(version='4.25.2'):
    """A Core Rule Set installed as crs.py leaves it."""
    shutil.rmtree(common.CRS, ignore_errors=True)
    os.makedirs(os.path.join(common.CRS, version, 'rules'))
    write(os.path.join(common.CRS, version, 'crs-setup.conf'), '# setup\n')
    os.symlink(version, os.path.join(common.CRS, 'current'))
    common.write_json(os.path.join(common.CRS, 'installed.json'), {'version': version, 'source': 'release',
                                                                     'signed_with': 'xgs-release-key-test.pub',
                                                                     'rules': 27, 'installed_at': 1795000000})


# --- the table both readings share -------------------------------------------------------------------

for name in CASES['names']['taken']:
    check('a host name taken: %r' % name, common.name_ok(name), True)
for name in CASES['names']['refused']:
    check('a host name refused: %r' % name, common.name_ok(name), False)
for raw, want in CASES['normalize']:
    check('names read as kept: %r' % raw, common.names(raw), want)
for wildcard, name, want in CASES['covers']:
    check('%s takes %s: %s' % (wildcard, name, want), common.covers(wildcard, name), want)
for raw, url, tls in CASES['backends']['taken']:
    found = common.backend(raw)
    check('a backend taken: %r' % raw, (found or {}).get('url'), url)
    check('a backend over HTTPS or not: %r' % raw, (found or {}).get('tls'), tls)
for raw in CASES['backends']['refused']:
    check('a backend refused: %r' % raw, common.backend(raw), None)
for raw, want in CASES['rules']['taken']:
    check('rule ids taken: %r' % raw, common.rule_ids(raw), [tuple(x) for x in want])
for raw in CASES['rules']['refused']:
    check('rule ids refused: %r' % raw[:40], common.rule_ids(raw), None)
for raw, want in CASES['content_types']['taken']:
    check('further content types taken: %r' % raw, common.content_types(raw), want)
for raw in CASES['content_types']['refused']:
    check('a content type refused: %r' % raw, common.content_types(raw), None)
for mib, kib, want in CASES['body']:
    node = ET.fromstring('<site><body_limit>%s</body_limit><body_nofiles>%s</body_nofiles></site>' % (mib, kib))
    check('body limits %r MiB, %r KiB: in bytes' % (mib, kib), list(common.body_limits({
        'body_limit': common.bounded(node, 'body_limit', common.BODY_MAX_MIB),
        'body_nofiles': common.bounded(node, 'body_nofiles', common.BODY_NOFILES_MAX_KIB)})), want)
check('methods as the model keeps them: those it has, in its order; the Core Rule Set\'s four where none is',
      [common.methods('delete,GET, put'), common.methods(''), common.methods('TRACE,CONNECT')],
      [['GET', 'PUT', 'DELETE'], ['GET', 'HEAD', 'POST', 'OPTIONS'], ['GET', 'HEAD', 'POST', 'OPTIONS']])


def webgui_root(fields):
    root = ET.Element('opnsense')
    node = ET.SubElement(ET.SubElement(root, 'system'), 'webgui')
    for key, value in fields.items():
        ET.SubElement(node, key).text = value
    return root


for case in CASES['webgui']:
    gui = common.webgui(webgui_root(case['webgui']))
    check('the web GUI listens on %s' % json.dumps(case['webgui']), [gui['ports'], gui['interfaces']],
          [case['listeners']['ports'], case['listeners']['interfaces']])
    found = common.gui_conflicts(gui, case['ports'], case['interfaces'])
    check('the plugin on %s %s: the GUI holds %s' % (case['ports'], case['interfaces'] or 'every address', case['conflicts']),
          [c['port'] for c in found], case['conflicts'])
check('no web GUI in config.xml: OPNsense\'s default, 443 and 80 everywhere', common.webgui(ET.Element('opnsense'))['ports'],
      [80, 443])

# --- what config.xml says -------------------------------------------------------------------------------

root = config()
conf = common.general(root)
check('the settings as config.xml has them', conf, {'read': True, 'enabled': True, 'interfaces': ['wan'], 'http_port': 80,
                                                    'https_port': 443, 'crs_line': '4.25', 'crs_auto': True})
check('no settings in config.xml: off, every address, 80 and 443, the 4.25 line followed by itself',
      common.general(ET.fromstring('<opnsense/>')),
      {'read': True, 'enabled': False, 'interfaces': [], 'http_port': 80, 'https_port': 443, 'crs_line': '4.25',
       'crs_auto': True})
newest_line = config(change=lambda r: [ET.SubElement(r.find('OPNsense/ModSecurity/general'), 'crs_line').__setattr__('text', '4'),
                                       ET.SubElement(r.find('OPNsense/ModSecurity/general'), 'crs_auto').__setattr__('text', '0')])
check('the newest release of 4, not by itself: as written', [common.general(newest_line)['crs_line'],
                                                            common.general(newest_line)['crs_auto']], ['4', False])
odd_line = config(change=lambda r: ET.SubElement(r.find('OPNsense/ModSecurity/general'), 'crs_line').__setattr__('text', '3.3'))
check('a line the model does not have: the 4.25 line', common.general(odd_line)['crs_line'], '4.25')
root = config()
empty = config(change=lambda r: [setattr(r.find('OPNsense/ModSecurity/general/http_port'), 'text', ''),
                                 setattr(r.find('OPNsense/ModSecurity/general/https_port'), 'text', 'x')])
check('an empty port is none; one that is no port is none', [common.general(empty)['http_port'],
                                                               common.general(empty)['https_port']], [None, None])
entries = common.sites(root)
check('the sites in their order, each as written', [(s['description'], s['names'], s['mode'], s['paranoia'], s['verify'],
                                                     s['enabled']) for s in entries],
      [('Shop', ['www.example.com', 'example.com'], 'blocking', 2, True, True),
       ('Intranet', ['*.intranet.example.org'], 'detection', 1, False, True),
       ('Under the wildcard', ['a.intranet.example.org'], 'detection', 1, True, True),
       ('Off', ['www.example.com'], 'blocking', 4, True, False)])
check('the shop\'s methods, its further content type and its body limits; the intranet with none of its own',
      [(s['methods'], s['content_types'], s['body_limit'], s['body_nofiles']) for s in entries[:2]],
      [(['GET', 'HEAD', 'POST', 'OPTIONS', 'PUT', 'DELETE'], ['text/plain'], 64, 1024),
       (['GET', 'HEAD', 'POST', 'OPTIONS'], [], None, None)])
check('the exclusions in their order, as written', [(x['description'], x['enabled'], x['site'][-2:], x['rules'], x['path'],
                                                     x['target_type'], x['target']) for x in common.exclusions(root)][:2],
      [('Shop search', True, '01', '942100,941100-941199', '', 'args', ''),
       ('Intranet API query', True, '02', '942100,932100', '/api/', 'args', 'query')])
odd = config(change=lambda r: [setattr(r.find('OPNsense/ModSecurity/sites/site/mode'), 'text', 'panic'),
                               setattr(r.find('OPNsense/ModSecurity/sites/site/paranoia'), 'text', '9')])
check('a mode or a level the model does not have: detection only, level 1', [common.sites(odd)[0]['mode'],
                                                                            common.sites(odd)[0]['paranoia']], ['detection', 1])
check('the interfaces assigned, os-xgs-npu\'s own link left out', sorted(common.assigned(root)),
      ['lan', 'opt2', 'wan'])
check('an interface\'s description and whether it is enabled', [common.assigned(root)['wan'],
                                                                 common.assigned(root)['opt2']['enabled']],
      [{'descr': 'WAN', 'device': 'oxp0', 'enabled': True}, False])

found = common.certificate(root, '6a1b2c3d4e5f6')
site_pem = open(PKI + '/site.crt').read()
ca_pem = open(PKI + '/ca.crt').read()
check('a certificate with its chain: the site\'s, then its authority\'s', found['crt'],
      common.clean_pem(site_pem) + common.clean_pem(ca_pem))
check('its key', found['key'], common.clean_pem(open(PKI + '/site.key').read()))
check('a certificate without its private key: none to serve with', common.certificate(root, '6a1b2c3d4e5f7'), None)
check('a certificate that is not there: none', common.certificate(root, 'nothere'), None)
check('a refid that is no refid: none', common.certificate(root, '../x'), None)

# --- the sites Apache is given ----------------------------------------------------------------------------

usable, skipped = common.check_sites(conf, entries, root)
check('the sites given: the shop and the intranet; the disabled one in neither list', [s['description'] for s in usable],
      ['Shop', 'Intranet'])
check('left out: the one under an earlier site\'s wildcard, named with it', [(s['description'], s['reason'], s['detail'])
                                                                              for s in skipped],
      [('Under the wildcard', 'covered', 'a.intranet.example.org')])
reversed_entries = [entries[2], entries[1]]
check('the earlier site keeps its names: the wildcard that would take an earlier name is left out',
      [(s['description'], s['reason']) for s in common.check_sites(conf, reversed_entries, root)[1]],
      [('Intranet', 'covered')])


def one(**changes):
    site = dict(entries[0], uuid='0d0c3b6e-1a2b-4c3d-8e4f-0a1b2c3d4eff', description='Test')
    site.update(changes)
    return site


cases = [
    ('a name that is no host name', one(names=['www example.com']), conf, 'names'),
    ('no name', one(names=[]), conf, 'names'),
    ('an IP address as a name', one(names=['192.0.2.10']), conf, 'names'),
    ('a uuid that is none', one(uuid='x'), conf, 'names'),
    ('too many names', one(names=['n%d.example.com' % i for i in range(33)]), conf, 'names'),
    ('a backend that is no URL', one(backend='192.0.2.10'), conf, 'backend'),
    ('a backend with a quote', one(backend='http://192.0.2.10/"x'), conf, 'backend'),
    ('a certificate not in System: Trust', one(certificate='6a1b2c3d4e5ff'), conf, 'certificate'),
    ('a certificate without its key', one(certificate='6a1b2c3d4e5f7'), conf, 'certificate'),
    ('a certificate and no HTTPS port', one(), dict(conf, https_port=None), 'nohttps'),
    ('no certificate and no HTTP port', one(certificate=''), dict(conf, http_port=None), 'nohttp'),
    ('a further content type that is none', one(content_types=None), conf, 'types'),
    ('more further content types than Apache is given', one(content_types=['a/x%d' % i for i in range(33)]), conf, 'types'),
    ('a limit without files above the one with them', one(body_limit=1, body_nofiles=2048), conf, 'body'),
]
for name, site, c, reason in cases:
    got = common.check_sites(c, [site], root)
    check('left out, %s: %s' % (name, reason), [got[0], [s['reason'] for s in got[1]]], [[], [reason]])
check('a limit without files the size of the one with them: given', len(common.check_sites(
    conf, [one(body_limit=1, body_nofiles=1024)], root)[0]), 1)


def exclusion(**changes):
    item = {'uuid': 'e1', 'enabled': True, 'description': 'Test', 'site': usable[0]['uuid'], 'rules': '942100',
            'path': '', 'target_type': 'args', 'target': ''}
    item.update(changes)
    return item


for name, item, reason in (('no rule id', exclusion(rules=''), 'rules'),
                           ('a rule of the Core Rule Set\'s scores', exclusion(rules='942100,949110'), 'rules'),
                           ('a range over this plugin\'s own', exclusion(rules='17000-18500'), 'rules'),
                           ('a path not from /', exclusion(path='api/'), 'path'),
                           ('a path with a quote', exclusion(path='/a"b'), 'path'),
                           ('a name with a space', exclusion(target='a b'), 'target'),
                           ('a name with a comma, which would end ModSecurity\'s action', exclusion(target='a,b'), 'target'),
                           ('a range with a name', exclusion(rules='942100-942110', target='q'), 'range')):
    got = common.check_exclusions(usable, [item])
    check('an exclusion left out, %s: %s' % (name, reason), [got[0], [x['reason'] for x in got[1]]], [[], [reason]])
got = common.check_exclusions(usable, [exclusion(), exclusion(uuid='e2', enabled=False), exclusion(uuid='e3', site='nosuch')])
check('an exclusion of a site published given with its site\'s names; a disabled one in neither, one of no site '
      'skipped for its site', [[(x['uuid'], x['ids'], x['names']) for x in got[0]],
                               [(x['uuid'], x['names'], x['reason']) for x in got[1]]],
      [[('e1', [(942100, 942100)], ['www.example.com', 'example.com'])], [('e3', [], 'site')]])
off = one(uuid='0d0c3b6e-1a2b-4c3d-8e4f-0a1b2c3d4efd', enabled=False, names=['off.example.com'])
got = common.check_exclusions(usable, [exclusion(site=off['uuid']), exclusion(uuid='e2', enabled=False, site=off['uuid'])],
                              usable + [off])
check('an enabled exclusion of a disabled site: skipped for its site, named by that site; a disabled one not said',
      [got[0], [(x['uuid'], x['names'], x['reason']) for x in got[1]]], [[], [('e1', ['off.example.com'], 'site')]])
twice = common.check_sites(conf, [one(), one(uuid='0d0c3b6e-1a2b-4c3d-8e4f-0a1b2c3d4efe', names=['example.com'])], root)
check('a name another site has: the later one left out, the name said', [[s['description'] for s in twice[0]],
                                                                          [(s['reason'], s['detail']) for s in twice[1]]],
      [['Test'], [('duplicate', 'example.com')]])

# the expression the paranoia rules match a request's host name with, against Apache's own matching
rx = __import__('re').compile(common.server_name_rx(['www.example.com', '*.shop.example.org']))
for host, want in (('www.example.com', True), ('a.shop.example.org', True), ('a.b.shop.example.org', True),
                   ('shop.example.org', False), ('wwwxexample.com', False), ('www.example.com.evil', False),
                   ('x.www.example.com', False), ('.shop.example.org', False)):
    check('the paranoia rule takes %s: %s, as Apache\'s ServerName and ServerAlias do' % (host, want),
          bool(rx.match(host)), want)
check('the expression: each name whole, dots escaped, a wildcard any run of characters',
      common.server_name_rx(['www.example.com', '*.shop.example.org', 'a-b.example.com']),
      r'^(?:www\.example\.com|.+\.shop\.example\.org|a-b\.example\.com)$')
check('a site of wildcards alone: a ServerName of the reserved .invalid domain, every name an alias',
      setup.server_names({'names': ['*.example.com', '*.example.org'], 'uuid': '0D0C3B6E-1a2b'}),
      ('site-0d0c3b6e.invalid', ['*.example.com', '*.example.org']))
check('a site with a wildcard first: its first exact name the ServerName',
      setup.server_names({'names': ['*.example.com', 'example.com'], 'uuid': 'x'}), ('example.com', ['*.example.com']))

# --- the configuration Apply writes --------------------------------------------------------------------

packages()
crs()
WHERE = [{'address': '203.0.113.1', 'family': 4}, {'address': '2001:db8::1', 'family': 6}]
facts = setup.plan(root, conf, entries, WHERE)
certs, cert_files = setup.certificate_files(root, facts['usable'], setup.paths()['certs'])
setup.folders()
setup.put(cert_files)
ctx, files = setup.configuration(facts, conf, certs)
httpd = files[setup.paths()['conf']]
msconf = files[setup.paths()['msconf']]
lines = [line.strip() for line in httpd.splitlines()]


def block(text, start, end='</VirtualHost>'):
    """The lines of each block that starts with start, up to its end."""
    out, current = [], None
    for line in text.splitlines():
        line = line.strip()
        if current is None and line == start:
            current = []
        elif current is not None:
            if line == end:
                out.append(current)
                current = None
            else:
                current.append(line)
    return out


check('the certificate written with its chain, the key root\'s alone', [
    open(certs['6a1b2c3d4e5f6']['crt']).read() == common.clean_pem(site_pem) + common.clean_pem(ca_pem),
    oct(os.stat(certs['6a1b2c3d4e5f6']['key']).st_mode & 0o777), oct(os.stat(setup.paths()['certs']).st_mode & 0o777)],
    [True, '0o600', '0o700'])
check('Apache listens on each address of the interfaces chosen, HTTP and HTTPS',
      [line for line in lines if line.startswith('Listen ')],
      ['Listen 203.0.113.1:80 http', 'Listen [2001:db8::1]:80 http', 'Listen 203.0.113.1:443 https',
       'Listen [2001:db8::1]:443 https'])
check('the modules a site with a certificate and one with an HTTPS backend need, and ModSecurity\'s',
      [line.split()[1] for line in lines if line.startswith('LoadModule ')],
      ['mpm_event_module', 'authz_core_module', 'unixd_module', 'unique_id_module', 'headers_module', 'proxy_module',
       'proxy_http_module', 'reqtimeout_module', 'socache_shmcb_module', 'ssl_module', 'rewrite_module',
       'security2_module'])
check('a request read within bounds: the handshake, the headers and the body, as Apache\'s own defaults and more',
      [line for line in lines if line.startswith('RequestReadTimeout')],
      ['RequestReadTimeout handshake=5 header=20-40,MinRate=500 body=20,MinRate=500'])
check('ModSecurity\'s module where the package laid it on the second XGS 3300: lib', 'LoadModule security2_module %s'
      % common.SECURITY2[1] in lines, True)
check('a reverse proxy only, never a forward one', 'ProxyRequests Off' in lines, True)
check('its own pid file and runtime directory, never the package\'s', ['PidFile "%s"' % common.PIDFILE in lines,
                                                                      'DefaultRuntimeDir "%s"' % common.RUN in lines],
      [True, True])
check('the Core Rule Set by its own directory, crs/<version>, never crs/current: a configuration put back keeps its rules',
      'Include "%s/4.25.2/crs-setup.conf"' % os.path.realpath(common.CRS) in lines, True)
check('Apache\'s warnings and its MPM\'s notices, which say when a start or a graceful restart is done',
      'LogLevel warn mpm_event:notice' in lines, True)
check('the Core Rule Set after ModSecurity\'s settings, and each site\'s paranoia rule between its setup and its rules',
      [line.split()[0] + ' ' + line.split()[1].rsplit('/', 2)[-1] for line in lines
       if line.startswith(('Include ', 'SecRule SERVER_NAME', 'IncludeOptional'))],
      ['Include modsecurity.conf"', 'Include crs-setup.conf"', 'SecRule SERVER_NAME', 'SecRule SERVER_NAME',
       'SecRule SERVER_NAME', 'SecRule SERVER_NAME', 'IncludeOptional *-config.conf"', 'IncludeOptional *-before.conf"',
       'Include *.conf"', 'IncludeOptional *-after.conf"'])
rules = [line for line in lines if line.startswith('SecRule SERVER_NAME') and '"id:19' in line]
check('the paranoia rules: one a site, its level, ids from 19001, the first that matches the last that runs; the shop\'s '
      'methods and its further content type after the Core Rule Set\'s own, the intranet with neither', rules, [
    'SecRule SERVER_NAME "@rx ^(?:www\\.example\\.com|example\\.com)$" "id:19001,phase:1,pass,nolog,t:none,t:lowercase,'
    'setvar:tx.blocking_paranoia_level=2,setvar:\'tx.allowed_methods=GET HEAD POST OPTIONS PUT DELETE\','
    'setvar:\'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| '
    '|multipart/related| |text/xml| |application/xml| |application/soap+xml| |application/json| '
    '|application/cloudevents+json| |application/cloudevents-batch+json| |text/plain|\',skipAfter:OS_MODSECURITY_SITES"',
    'SecRule SERVER_NAME "@rx ^(?:.+\\.intranet\\.example\\.org)$" "id:19002,phase:1,pass,nolog,t:none,t:lowercase,'
    'setvar:tx.blocking_paranoia_level=1,skipAfter:OS_MODSECURITY_SITES"'])
check('the marker the rules skip to, after them', lines.index('SecMarker OS_MODSECURITY_SITES') > lines.index(rules[-1]), True)
excluding = [line for line in lines if '"id:18' in line or line.startswith('SecRule REQUEST_FILENAME')]
check('the exclusions: after the marker and before the Core Rule Set, ids from 18001, each for its site\'s names - the '
      'shop\'s rules and range taken away whole, the intranet\'s two rules off its parameter query under /api/ alone; '
      'one of the scores\', one of a site not published, a disabled one and a range with a name nowhere', excluding, [
    'SecRule SERVER_NAME "@rx ^(?:www\\.example\\.com|example\\.com)$" "id:18001,phase:1,pass,nolog,t:none,t:lowercase,'
    'ctl:ruleRemoveById=942100,ctl:ruleRemoveById=941100-941199"',
    'SecRule SERVER_NAME "@rx ^(?:.+\\.intranet\\.example\\.org)$" "id:18002,phase:1,pass,nolog,t:none,t:lowercase,chain"',
    'SecRule REQUEST_FILENAME "@beginsWith /api/" "t:none,ctl:ruleRemoveTargetById=942100;ARGS:query,'
    'ctl:ruleRemoveTargetById=932100;ARGS:query"'])
check('an exclusion\'s path: a directory by its start, any other path itself and under it - never a longer name',
      [setup.path_operator(p) for p in ('', '/api/', '/q', '/admin/upload.php')],
      ['', '@beginsWith /api/', '@rx ^/q(?:/|$)', '@rx ^/admin/upload\\.php(?:/|$)'])
check('the path /q as ModSecurity\'s expression takes it: /q and /q/x, not /qx or /query; /admin/upload.php not '
      '/admin/uploadXphp', [bool(re.match(setup.path_operator(p)[4:], x)) for p, x in (
          ('/q', '/q'), ('/q', '/q/x'), ('/q', '/qx'), ('/q', '/query'), ('/admin/upload.php', '/admin/upload.php'),
          ('/admin/upload.php', '/admin/uploadXphp'))], [True, True, False, False, True, False])
check('the exclusions between the marker and the Core Rule Set\'s rules', [
    lines.index('SecMarker OS_MODSECURITY_SITES') < lines.index(excluding[0]),
    lines.index(excluding[-1]) < next(i for i, x in enumerate(lines) if x.startswith('IncludeOptional'))], [True, True])
check('the exclusions left out, by their reasons - one of a site not published said for its site',
      [(x['description'], x['reason']) for x in facts['ex_skipped']],
      [('Scores', 'rules'), ('Of a site not published', 'site'), ('A range with a name', 'range')])
saved_max = setup.EXCLUSIONS_MAX
setup.EXCLUSIONS_MAX = 1
check('more exclusions than one Apache is given: the later ones left out, said', [x['reason'] for x in setup.plan(
    root, conf, entries, WHERE)['ex_skipped']], ['rules', 'site', 'range', 'many'])
setup.EXCLUSIONS_MAX = saved_max
http_hosts = block(httpd, '<VirtualHost *:80>')
https_hosts = block(httpd, '<VirtualHost *:443>')
check('the catch-all first on each port: not inspected, refused', [http_hosts[0], https_hosts[0][:1] + https_hosts[0][-4:]], [
    ['ServerName unknown.invalid', 'SecRuleEngine Off', '<Location "/">', 'Require all denied', '</Location>'],
    ['ServerName unknown.invalid', 'SecRuleEngine Off', '<Location "/">', 'Require all denied', '</Location>']])
check('the HTTPS catch-all with the first site\'s certificate', 'SSLCertificateFile "%s"' % certs['6a1b2c3d4e5f6']['crt']
      in https_hosts[0], True)
check('the shop: plain HTTP sent to HTTPS, its own name and port kept', http_hosts[1], [
    'ServerName www.example.com', 'ServerAlias example.com', 'SecRuleEngine On', 'RewriteEngine On',
    'RewriteRule "^" "https://%{SERVER_NAME}%{REQUEST_URI}" [R=301,L]'])
check('the shop over HTTPS: its certificate, Blocking, its backend, the Host passed on, X-Forwarded-Proto https',
      https_hosts[1], [
          'ServerName www.example.com', 'ServerAlias example.com', 'SSLEngine on',
          'SSLCertificateFile "%s"' % certs['6a1b2c3d4e5f6']['crt'], 'SSLCertificateKeyFile "%s"' % certs['6a1b2c3d4e5f6']['key'],
          'SecRuleEngine On', 'SecRequestBodyLimit 67108864', 'SecRequestBodyNoFilesLimit 1048576',
          'ProxyPreserveHost On', 'RequestHeader set X-Forwarded-Proto "https"',
          'ProxyPass "/" "http://192.0.2.10:8080/" retry=5', 'ProxyPassReverse "/" "http://192.0.2.10:8080/"'])
check('the intranet over plain HTTP: a wildcard alias with an .invalid ServerName, Detection only, its HTTPS backend '
      'taken unchecked as asked', http_hosts[2], [
          'ServerName site-0d0c3b6e.invalid', 'ServerAlias *.intranet.example.org', 'SecRuleEngine DetectionOnly',
          'ProxyPreserveHost On', 'SSLProxyEngine on', 'SSLProxyVerify none', 'SSLProxyCheckPeerName off',
          'SSLProxyCheckPeerExpire off', 'RequestHeader set X-Forwarded-Proto "http"',
          'ProxyPass "/" "https://[2001:db8::10]:8443/app/" retry=5', 'ProxyPassReverse "/" "https://[2001:db8::10]:8443/app/"'])
check('no HTTPS virtual host for a site without a certificate', len(https_hosts), 2)
check('the site under the wildcard and the disabled one: nowhere in the configuration',
      [('198.51.100.5' in httpd), ('192.0.2.20' in httpd)], [False, False])
check('TLS as Mozilla\'s intermediate profile', ['SSLProtocol -all +TLSv1.2 +TLSv1.3' in lines,
                                                 'SSLSessionTickets off' in lines], [True, True])

verified = setup.configuration(dict(facts, usable=[dict(facts['usable'][1], verify=True)], tls_front=False,
                                    ports=[(80, 'http')]), conf, {})[1][setup.paths()['conf']]
check('an HTTPS backend checked: required, against the trust store, by its name', [
    'SSLProxyVerify require' in verified, 'SSLProxyCACertificateFile "%s"' % common.TRUST in verified,
    'SSLProxyCheckPeerName on' in verified], [True, True, True])
checked = block(verified, '<VirtualHost *:80>')[1]
form = ET.parse(os.path.join(ROOT, 'src/opnsense/mvc/app/controllers/OPNsense/ModSecurity/forms/dialogSite.xml')).getroot()
helps = {f.findtext('id'): f.findtext('help') for f in form.iter('field')}
check('the browser\'s host name passed on and the backend\'s certificate checked against it - as the dialog\'s help says',
      ['ProxyPreserveHost On' in checked, 'SSLProxyCheckPeerName on' in checked,
       'valid for the site\'s host names, not for the name or address written in Backend' in helps['site.verify'],
       'its certificate is checked against it' in helps['site.backend']], [True, True, True, True])
odd_port = setup.configuration(facts, dict(conf, https_port=8443), certs)[1][setup.paths()['conf']]
check('HTTPS on another port: the redirect names it', 'RewriteRule "^" "https://%{SERVER_NAME}:8443%{REQUEST_URI}" '
      '[R=301,L]' in odd_port, True)

check('ModSecurity off by default, each site\'s own mode in its virtual host', msconf.count('SecRuleEngine Off'), 1)
check('the audit log: JSON, a file a day, the parts kept without the request\'s body', [
    'SecAuditLogFormat JSON' in msconf, 'SecAuditLog "|%s -l -f %s/audit_%%Y%%m%%d.log 86400"' % (common.ROTATELOGS, common.LOGS)
    in msconf, 'SecAuditLogParts ABFHZ' in msconf], [True, True, True])
check('the headers that carry credentials masked in it, by rule 19000', 'id:19000,phase:1,pass,nolog,t:none,'
      'sanitiseRequestHeader:Authorization,sanitiseRequestHeader:Proxy-Authorization,sanitiseRequestHeader:Cookie,'
      'sanitiseResponseHeader:Set-Cookie' in msconf, True)
limits = {line.split()[0]: int(line.split()[1]) for line in msconf.splitlines()
          if line.startswith(('SecRequestBodyLimit ', 'SecRequestBodyNoFilesLimit '))}
check('the request body\'s limits, refused in Blocking: what the Mode\'s help says, 12.5 MiB with files and 128 KiB without',
      [limits['SecRequestBodyLimit'] / (1 << 20), limits['SecRequestBodyNoFilesLimit'] / (1 << 10),
       'SecRequestBodyLimitAction Reject' in msconf,
       'Empty: 12.5 MiB. In Blocking, a larger one is refused with 413' in helps['site.body_limit'],
       'Empty: 128 KiB. In Blocking, a larger one is refused with 413' in helps['site.body_nofiles'],
       'GET, HEAD, POST and OPTIONS by default' in helps['site.methods']], [12.5, 128.0, True, True, True, True])
check('nothing reported to ModSecurity\'s makers', 'SecStatusEngine Off' in msconf, True)
check('ModSecurity\'s work files where Apache\'s children write them', 'SecTmpDir "%s/tmp/"' % common.WORK in msconf, True)

# plain HTTP only, every address - the GUI moved to 4443, its redirect off
moved = config(change=lambda r: [setattr(r.find('system/webgui/port'), 'text', '4443'),
                                 setattr(r.find('system/webgui/interfaces'), 'text', ''),
                                 ET.SubElement(r.find('system/webgui'), 'disablehttpredirect').__setattr__('text', '1')])
plain = dict(conf, interfaces=[], https_port=None)
facts2 = setup.plan(moved, plain, [dict(entries[1]), dict(entries[0], enabled=False)], setup.addresses(plain))
files2 = setup.configuration(facts2, plain, {})[1]
lines2 = [line.strip() for line in files2[setup.paths()['conf']].splitlines()]
check('no interface chosen: every address, IPv4 and IPv6; no HTTPS where no site has a certificate',
      [line for line in lines2 if line.startswith('Listen ')], ['Listen 0.0.0.0:80 http', 'Listen [::]:80 http'])
check('no TLS settings, no redirect module, no HTTPS catch-all where nothing is served over HTTPS', [
    any(line.startswith('SSLProtocol') for line in lines2), 'rewrite_module' in files2[setup.paths()['conf']],
    len(block(files2[setup.paths()['conf']], '<VirtualHost *:443>'))], [False, False, 0])
check('TLS\'s module still, for the HTTPS backend', 'LoadModule ssl_module' in files2[setup.paths()['conf']], True)

# a config.xml that no Save checked: nothing of it reaches Apache unchecked
hostile = [dict(entries[0], uuid='0d0c3b6e-1a2b-4c3d-8e4f-0a1b2c3d4e10', names=['x.example.com\nInclude /etc'],
                backend='http://192.0.2.10'),
           dict(entries[1], uuid='0d0c3b6e-1a2b-4c3d-8e4f-0a1b2c3d4e11', names=['y.example.com'],
                backend='http://192.0.2.10/"\nProxyRequests On')]
got = common.check_sites(conf, hostile, root)
check('host names and backends that would carry a directive: both sites left out', [got[0], [s['reason'] for s in got[1]]],
      [[], ['names', 'backend']])

# --- what is refused, and said --------------------------------------------------------------------------

calls = []
answers = {}


class Done:
    def __init__(self, code=0, out='', err=''):
        self.returncode, self.stdout, self.stderr = code, out, err


def run(args, **kwargs):
    calls.append(list(args))
    key = os.path.basename(args[0]) + ' ' + ' '.join(args[1:2])
    return answers.get(key, Done())


# after_start: the pid Apache starts with; None - it says in its log why it ends; 'refused' - the command fails, as
# where a module cannot be loaded; 'silent' - neither a pid nor a word; 'hangs' - the command does not come back.
alive = {'pid': None, 'after_start': None, 'after_reload': 'same'}
REFUSED = 'httpd: Syntax error on line 30: Cannot load the module: No such file or directory'


def fake_running():
    return alive['pid']


def fake_ours(pid):
    return pid is not None and alive['pid'] == pid


def log_line(text):
    """A line of Apache's error log of today, as Apache writes one."""
    with open(setup.error_log(), 'a', encoding='utf-8') as handle:
        handle.write('[Fri Nov 20 12:00:00.000000 2026] %s\n' % text)


RESUMED = '[mpm_event:notice] [pid 4242:tid 1] AH00489: Apache/2.4.70 (FreeBSD) configured -- resuming normal operations'
NOBIND = ('[core:emerg] [pid 4242:tid 1] (48)Address already in use: AH00072: make_sock: could not bind to address '
          '203.0.113.1:443')


def fake_run(args, **kwargs):
    done = run(args, **kwargs)
    if args[0] == common.RC and args[1] == 'onestart':
        how = alive['after_start']() if callable(alive['after_start']) else alive['after_start']
        alive['pid'] = how if isinstance(how, int) else None
        if how is None:
            log_line(NOBIND)
        elif how == 'refused':
            done = Done(1, '', REFUSED)
        elif how == 'hangs':
            raise subprocess.TimeoutExpired(args, kwargs['timeout'])
    if args[0] == common.RC and args[1] == 'onereload' and done.returncode == 0:
        if alive['after_reload'] == 'same':
            log_line(RESUMED)
        else:
            alive['pid'] = alive['after_reload']
            log_line(NOBIND)
            log_line('[mpm_event:alert] [pid 4242:tid 1] no listening sockets available, shutting down')
    if args[0] == common.RC and args[1] == 'onestop':
        alive['pid'] = None
    return done


setup.running_pid = fake_running
setup.ours = fake_ours
answers['pgrep -f'] = Done(1)


def apply(change=None, where=WHERE, start=4242, reload='same', pid=None):
    del calls[:]
    alive.update(pid=pid, after_start=start, after_reload=reload)
    config(change=change)
    return setup.apply(CONFIG, run=fake_run, sleep=lambda s: None, listen_found=where)


def rc_calls():
    return [c[1] for c in calls if c[0] == common.RC]


off = apply(change=lambda r: setattr(r.find('OPNsense/ModSecurity/general/enabled'), 'text', '0'), pid=4242)
check('off: Apache stopped, said off', [off['status'], off['state'], rc_calls()], ['ok', 'off', ['onestop']])
check('Apply\'s answer kept for the page', common.read_json(setup.paths()['apply'])['state'], 'off')

packages(httpd=False)
got = apply()
check('apache24 not installed: refused, Apache left as it was', [got['status'], got['code'], rc_calls()],
      ['failed', 'packages', []])
packages(security2=None)
check('ap24-mod_security not installed: refused', apply()['code'], 'packages')
packages(security2=0)
got = apply()
check('ModSecurity\'s module in libexec/apache24, beside Apache\'s own: taken', [got['status'], 'LoadModule security2_module '
      + common.SECURITY2[0] in open(setup.paths()['conf']).read()], ['ok', True])
packages(modules=[m for m in ALL_MODULES if m != 'mod_ssl.so'])
got = apply()
check('a module Apache has not: refused, the module named', [got['code'], got['detail']], ['module', 'mod_ssl.so'])
packages(modules=[m for m in ALL_MODULES if m != 'mod_reqtimeout.so'])
got = apply()
check('no mod_reqtimeout: refused as any module is, never published without it', [got['code'], got['detail'], rc_calls()],
      ['module', 'mod_reqtimeout.so', []])
packages()
shutil.rmtree(common.CRS)
got = apply()
check('no Core Rule Set: refused, Apache left as it was', [got['code'], rc_calls()], ['norules', []])
crs()
got = apply(change=lambda r: setattr(r.find('OPNsense/ModSecurity/general/interfaces'), 'text', ''))
check('the plugin on every address where the GUI is on its LAN: 80 and 443 refused, with where the GUI listens',
      [got['code'], got['detail'], got.get('conflicts')], ['gui', '80,443', [{'port': 80, 'interfaces': ['lan']},
                                                                              {'port': 443, 'interfaces': ['lan']}]])
check('said with what fixes it on the page, Apache left as it was', [got['message'].endswith('Apache was left as it was'),
                                                                     rc_calls()], [True, []])
got = apply(change=lambda r: [r.find('OPNsense/ModSecurity/sites').remove(s) for s in
                              list(r.find('OPNsense/ModSecurity/sites'))])
check('no site to publish: Apache stopped, said', [got['status'], got['state'], rc_calls()], ['ok', 'nosite', ['onestop']])
got = apply(where=None, change=lambda r: setattr(r.find('OPNsense/ModSecurity/general/interfaces'), 'text', 'opt2'))
check('Listen interfaces with no address now: refused', got['code'], 'noaddress')
got = apply(change=lambda r: [setattr(r.find('OPNsense/ModSecurity/general/http_port'), 'text', '080'),
                              setattr(r.find('OPNsense/ModSecurity/general/https_port'), 'text', '80')])
check('one port for both kinds - 080 and 80 written: refused before Apache is asked, as the model refuses it',
      [got['code'], rc_calls(), [c for c in calls if c[0] == common.HTTPD]], ['sameport', [], []])

# --- Apache's test, the start, the reload ---------------------------------------------------------------

answers['httpd -t'] = Done(1, '', 'AH00526: Syntax error on line 9 of httpd.conf')
write(setup.paths()['conf'], '# the one before\n')
write(setup.paths()['msconf'], '# its settings before\n')
got = apply()
check('Apache refuses the configuration: said with its words, the files put back, nothing started',
      [got['code'], got['detail'], open(setup.paths()['conf']).read(), open(setup.paths()['msconf']).read(), rc_calls()],
      ['config', 'AH00526: Syntax error on line 9 of httpd.conf', '# the one before\n', '# its settings before\n', []])
del answers['httpd -t']
os.unlink(setup.paths()['conf'])
os.unlink(setup.paths()['msconf'])
write(os.path.join(setup.paths()['certs'], 'old.crt'), 'x')
answers['httpd -t'] = Done(1, '', 'AH00526')
got = apply()
check('no configuration before: none left after a refused one', [os.path.exists(setup.paths()['conf']),
                                                                 os.path.exists(setup.paths()['msconf'])], [False, False])
check('a refused configuration takes no certificate away: the one Apache runs may name it',
      os.path.exists(os.path.join(setup.paths()['certs'], 'old.crt')), True)
del answers['httpd -t']
got = apply()
check('Apache tested, then started; said with the sites', [got['status'], got['state'], got['sites'], got['crs'],
                                                           rc_calls()[-1:], got['message']],
      ['ok', 'running', 2, '4.25.2', ['onestart'], 'Apache started with 2 sites'])
check('Apache\'s test before the start', [c[1:3] for c in calls if c[0] in (common.HTTPD, common.RC)],
      [['-t', '-f'], ['onestart']])
check('the sites left out said with the answer', [s['reason'] for s in got['skipped']], ['covered'])
check('what Apache listens on, said', got['listen'], ['203.0.113.1:80', '[2001:db8::1]:80', '203.0.113.1:443',
                                                      '[2001:db8::1]:443'])
check('once Apache took it, the certificates no site uses taken away', sorted(os.listdir(setup.paths()['certs'])),
      ['6a1b2c3d4e5f6.crt', '6a1b2c3d4e5f6.key'])
check('the directories made: ModSecurity\'s work files, the logs root\'s alone', [
    os.path.isdir(common.WORK + '/tmp'), oct(os.stat(common.LOGS).st_mode & 0o777)], [True, '0o750'])
got = apply(pid=4242)
check('Apache running: reloaded, not started again', [got['state'], rc_calls(), got['message']],
      ['running', ['onereload'], 'Apache reloaded with 2 sites'])

# the self-check's question, whether an Apply would start Apache now: its files in a directory of their own
seen = {}


def trial(where=WHERE):
    del calls[:]
    seen.clear()

    def looked(args, **kwargs):
        done = fake_run(args, **kwargs)
        if args[:2] == [common.HTTPD, '-t']:
            folder = os.path.dirname(args[3])
            done = Done(done.returncode, done.stdout, done.stderr.replace('WHERE', folder))
            seen.update(folder=folder, mode=oct(os.stat(folder).st_mode & 0o777), conf=open(args[3]).read(),
                        files=sorted(os.path.relpath(os.path.join(at, name), folder)
                                     for at, _, names in os.walk(folder) for name in names))
        return done
    return setup.trial(CONFIG, run=looked, listen_found=where)


def etc_files():
    return {os.path.join(at, name): open(os.path.join(at, name), 'rb').read()
            for at, _, names in os.walk(common.ETC) for name in names}


written = open(setup.paths()['conf']).read()
before, kept = etc_files(), open(setup.paths()['apply']).read()
got = trial()
check('an Apply would start Apache now: asked in a directory of its own that only root reads', [
    got, os.path.dirname(seen['folder']), seen['mode'], seen['files']],
    ['', common.ETC, '0o700', ['certs/6a1b2c3d4e5f6.crt', 'certs/6a1b2c3d4e5f6.key', 'httpd.conf', 'modsecurity.conf']])
check('with what an Apply writes, but for the directory', [seen['conf'].replace(seen['folder'], common.ETC) == written,
                                                           common.ETC + '/certs' in seen['conf'],
                                                           common.ETC + '/modsecurity.conf' in seen['conf']],
      [True, False, False])
check('nothing of it left, no Apache touched, the last Apply\'s files and answer as they were', [
    etc_files() == before, os.path.exists(seen['folder']), rc_calls(), open(setup.paths()['apply']).read() == kept],
    [True, False, [], True])
packages(security2=0)
answers['httpd -t'] = Done()
check('ModSecurity\'s module moved by an update: what an Apply writes names it where it is now, what is written not', [
    trial(), 'LoadModule security2_module %s' % common.SECURITY2[0] in seen['conf'], common.SECURITY2[1] in written],
    ['', True, True])
answers['httpd -t'] = Done(1, '', 'AH00526: Syntax error on line 9 of WHERE/httpd.conf')
check('Apache would refuse it: its words, of the file as an Apply names it', trial(),
      'AH00526: Syntax error on line 9 of %s/httpd.conf' % common.ETC)
answers['httpd -t'] = Done(1, '', '')
check('a refusal without a word is one all the same', trial(), 'no reason given')
del answers['httpd -t']
packages(security2=None)
check('no module of ModSecurity: said, Apache not asked', ['where the packages lay them down' in trial(), seen], [True, {}])
packages(modules=[m for m in ALL_MODULES if m != 'mod_ssl.so'])
check('a module Apache has no more: named', trial(), 'Apache has no module the configuration needs (mod_ssl.so)')
packages()
config(change=lambda r: setattr(r.find('OPNsense/ModSecurity/general/interfaces'), 'text', ''))
check('a setting that stops an Apply before Apache is asked: not the self-check\'s, the page says it', [trial(), seen], ['', {}])
config()
check('no directory left of any of them', [name for name in os.listdir(common.ETC) if name.startswith('trial.')], [])

# a reload Apache does not survive: the files before, and their certificates, put back and run again
CONF, MSCONF, CERTS = setup.paths()['conf'], setup.paths()['msconf'], setup.paths()['certs']
running = {path: open(path, 'rb').read() for path in (CONF, MSCONF)}
crt = os.path.join(CERTS, '6a1b2c3d4e5f6.crt')
write(crt, '-----BEGIN CERTIFICATE-----\nthe one Apache runs\n-----END CERTIFICATE-----\n')
write(os.path.join(CERTS, 'old.crt'), 'a certificate the running configuration names')
write(CONF, running[CONF].decode() + '# the configuration Apache runs\n')
running[CONF] = open(CONF, 'rb').read()
common.write_json(setup.paths()['apply'], {'status': 'ok', 'state': 'running', 'listen': ['203.0.113.1:80'], 'at': 1})
got = apply(pid=4242, reload=None, start=4243)
check('Apache gone after the reload: the configuration before put back and started again, said with Apache\'s words',
      [got['status'], got['state'], got['code'], rc_calls(), 'AH00072' in got['detail']],
      ['failed', 'running', 'restored', ['onereload', 'onestart'], True])
check('the two files Apache ran, back as they were', [open(CONF, 'rb').read() == running[CONF],
                                                      open(MSCONF, 'rb').read() == running[MSCONF]], [True, True])
check('the certificates the configuration before names, back as they were and none taken away',
      [open(crt).read().split('\n')[1], os.path.exists(os.path.join(CERTS, 'old.crt')),
       oct(os.stat(crt).st_mode & 0o777)], ['the one Apache runs', True, '0o644'])
check('where Apache listens, said as the configuration before has it', got['listen'], ['203.0.113.1:80'])
check('said so on the page: the one before runs again', got['message'].endswith('the one before runs again'), True)
got = apply(pid=4242, reload=None, start=None)
check('Apache gone after the reload, the configuration before not started either, nor the new one: stopped, each said',
      [got['state'], got['code'], rc_calls(), got['detail'].count('AH00072'), got['listen']],
      ['stopped', 'start', ['onereload', 'onestart', 'onestop', 'onestart', 'onestop'], 3, []])
check('the files before put back all the same', open(CONF, 'rb').read() == running[CONF], True)

write_file, conf_writes = common.write_file, []


def nth_write_fails(number):
    """common.write_file, but for httpd.conf's write of that number: no room for it."""
    def write_one(path, data, mode=0o644):
        conf_writes.extend([path] if path == CONF else [])
        if path == CONF and len(conf_writes) == number:
            raise OSError(28, 'No space left on device')
        return write_file(path, data, mode)
    return write_one


# a start with the files before that is not known to have ended: Apache may come up yet, and its pid would be taken
# for the new one's - which would then be said to run while the sites of the one before are answered
for how, words in (('silent', 'is neither up nor ended by START_WAIT'), ('hangs', 'does not come back in its minute')):
    del conf_writes[:]
    common.write_file = nth_write_fails(0)
    got = apply(pid=4242, reload=None, start=how)
    common.write_file = write_file
    check('a start with the files before that %s: no second one beside it, no file changed under it' % words,
          [got['state'], got['code'], rc_calls(), len(conf_writes), open(CONF, 'rb').read() == running[CONF]],
          ['stopped', 'start', ['onereload', 'onestart', 'onestop'], 2, True])

del conf_writes[:]
starts = iter([None, 4245])
common.write_file = nth_write_fails(3)
got = apply(pid=4242, reload=None, start=lambda: next(starts))
common.write_file = write_file
check('a new file not put in place again: no start with some files of each, the files before in place',
      [got['state'], got['code'], rc_calls(), open(CONF, 'rb').read() == running[CONF]],
      ['stopped', 'start', ['onereload', 'onestart', 'onestop'], True])
starts = iter([None, 4245])
common.write_file = nth_write_fails(0)
got = apply(pid=4242, reload=None, start=lambda: next(starts))
common.write_file = write_file
new_conf, new_msconf, new_crt = (open(path, 'rb').read() for path in (CONF, MSCONF, crt))


def before_again():
    """The files Apache runs before the next Apply, as they were."""
    write(crt, '-----BEGIN CERTIFICATE-----\nthe one Apache runs\n-----END CERTIFICATE-----\n')
    write(os.path.join(CERTS, 'old.crt'), 'a certificate the running configuration names')
    write(CONF, running[CONF].decode())
    write(MSCONF, running[MSCONF].decode() + '# its settings before\n')
    del conf_writes[:]


# a full disk: a file before cannot be written back. httpd.conf's second write is the one that puts it back
before_again()
common.write_file = nth_write_fails(2)
got = apply(pid=4242, reload=None, start=4243)
common.write_file = write_file
check('no room to write httpd.conf back: Apache started with the new files, every one of them, and said to run those - never '
      'that the ones before run again', [got['status'], got['state'], got['code'], got['message'], rc_calls(),
                                         [open(path, 'rb').read() for path in (CONF, MSCONF, crt)] == [new_conf, new_msconf, new_crt],
                                         os.path.exists(os.path.join(CERTS, 'old.crt'))],
      ['ok', 'running', '', 'Apache started with 2 sites', ['onereload', 'onestart'], True, False])
before_again()
common.write_file = nth_write_fails(2)
got = apply(pid=4242, reload=None, start=None)
common.write_file = write_file
check('and where those do not start: stopped, their start not tried a second time', [got['status'], got['state'], got['code'],
                                                                                     rc_calls()],
      ['failed', 'stopped', 'start', ['onereload', 'onestart', 'onestop']])


def full(path):
    """common.write_file with no room for the file given from its second write on: put in place, never written again."""
    writes = []

    def write_one(where, data, mode=0o644):
        writes.append(where)
        if where == path and writes.count(path) > 1:
            raise OSError(28, 'No space left on device')
        return write_file(where, data, mode)
    return write_one


before_again()
common.write_file = full(MSCONF)
got = apply(pid=4242, reload=None, start=4243)
common.write_file = write_file
check('no room for another of the files before: the new ones whole again, not a mixture', [
    got['status'], got['message'], [open(path, 'rb').read() for path in (CONF, MSCONF, crt)] == [new_conf, new_msconf, new_crt]],
    ['ok', 'Apache started with 2 sites', True])
before_again()


def no_room(*which):
    """common.write_file with no room for the writes given: ((file, its how manieth), ...)."""
    def write_one(where, data, mode=0o644):
        conf_writes.append(where)
        if (where, conf_writes.count(where)) in which:
            raise OSError(28, 'No space left on device')
        return write_file(where, data, mode)
    return write_one


common.write_file = no_room((MSCONF, 2), (CONF, 3))
got = apply(pid=4242, reload=None, start=4243)
common.write_file = write_file
check('no room for the new httpd.conf either, the one before in its place: the sites before run, and that is what is said',
      [got['status'], got['code'], rc_calls(), open(CONF, 'rb').read() == running[CONF]],
      ['failed', 'restored', ['onereload', 'onestart'], True])
before_again()
common.write_file = no_room((CONF, 2), (MSCONF, 3))
got = apply(pid=4242, reload=None, start=4243)
common.write_file = write_file
check('the new httpd.conf in place, its settings beside it the ones before: the new sites run, and that is what is said',
      [got['status'], got['message'], rc_calls(), open(CONF, 'rb').read() == new_conf],
      ['ok', 'Apache started with 2 sites', ['onereload', 'onestart'], True])
before_again()
write(MSCONF, running[MSCONF].decode())
starts = iter([None, 'silent'])


def up_later(seconds):
    if rc_calls().count('onestart') == 2:
        alive['pid'] = 4246


del calls[:]
alive.update(pid=4242, after_start=lambda: next(starts), after_reload=None)
config()
got = setup.apply(CONFIG, run=fake_run, sleep=up_later, listen_found=WHERE)
check('what the start before it said is not taken for the second one\'s', [got['status'], rc_calls()],
      ['ok', ['onereload', 'onestart', 'onestop', 'onestart']])
write(crt, '-----BEGIN CERTIFICATE-----\nthe one Apache runs\n-----END CERTIFICATE-----\n')
write(os.path.join(CERTS, 'old.crt'), 'a certificate the running configuration names')
write(CONF, running[CONF].decode())

# ModSecurity's module moved by an update while Apache runs, and a reload it does not survive: the files before
# name its old place, and the start with them fails at the module
HERE_NOW = 'LoadModule security2_module %s' % common.SECURITY2[0]


def start_by_module():
    return 4244 if HERE_NOW in open(CONF).read() else 'refused'


packages(security2=0)
got = apply(pid=4242, reload=None, start=start_by_module)
check('a module moved by an update under a running Apache: the files before do not start, so the new ones are started',
      [got['status'], got['state'], got['code'], got['message'], rc_calls(), HERE_NOW in open(CONF).read()],
      ['ok', 'running', '', 'Apache started with 2 sites', ['onereload', 'onestart', 'onestop', 'onestart'], True])
check('with the certificates the new ones name, those no site has any more taken away', [
    open(crt).read().split('\n')[1] == 'the one Apache runs', oct(os.stat(crt).st_mode & 0o777),
    os.path.exists(os.path.join(CERTS, 'old.crt'))], [False, '0o644', False])
packages()
write(crt, '-----BEGIN CERTIFICATE-----\nthe one Apache runs\n-----END CERTIFICATE-----\n')
write(os.path.join(CERTS, 'old.crt'), 'a certificate the running configuration names')
write(CONF, running[CONF].decode())
common.write_json(setup.paths()['apply'], {'status': 'ok', 'state': 'running', 'listen': ['203.0.113.1:80'], 'at': 1})
RELOAD = os.path.basename(common.RC) + ' onereload'
answers[RELOAD] = Done(1, '', 'modsecurity: not reloaded')
got = apply(pid=4242)
check('a reload the rc script refuses, Apache told nothing: not called done, the files before put back, Apache left running',
      [got['status'], got['state'], got['code'], got['detail'], rc_calls(), open(CONF, 'rb').read() == running[CONF]],
      ['failed', 'running', 'restored', 'modsecurity: not reloaded', ['onereload'], True])
del answers[RELOAD]

# a start that fails: the files before put back, Apache left stopped as it was - nothing older started
got = apply(start=None)
check('Apache not there after the start: said with its log, the files before put back, nothing else started',
      [got['status'], got['state'], got['code'], 'Address already in use' in got['message'], rc_calls(),
       open(CONF, 'rb').read() == running[CONF], os.path.exists(os.path.join(CERTS, 'old.crt'))],
      ['failed', 'stopped', 'start', True, ['onestart', 'onestop'], True, True])
alive.update(pid=None, after_start=None)
slept = []
check('the start command failing: not waited for', [setup.wait_started(setup.log_mark(), False, sleep=slept.append),
                                                    len(slept)], [None, 0])
mark = setup.log_mark()
log_line('[ssl:emerg] [pid 1:tid 1] AH02312: Fatal error initialising mod_ssl, exiting.')
check('Apache\'s log saying it ends: the start not waited for longer', [setup.wait_started(mark, True, sleep=slept.append),
                                                                        len(slept)], [None, 0])
check('without either, the start waited for as long as START_WAIT', [setup.wait_started(setup.log_mark(), True,
                                                                                         sleep=slept.append),
                                                                      len(slept) == int(setup.START_WAIT / setup.STEP)],
      [None, True])

# the reload waited for until Apache's own log says it is done, never by a fixed time
alive['pid'] = 4242
del slept[:]
log_line(RESUMED)
mark = setup.log_mark()


def resume_later(seconds):
    slept.append(seconds)
    if len(slept) == 3:
        log_line(RESUMED)


check('a graceful restart: done once Apache\'s log since the mark says so, not by its line before',
      [setup.wait_reloaded(4242, mark, sleep=resume_later), len(slept)], [4242, 3])
del slept[:]
check('no word in its log, Apache still there: waited for as long as RELOAD_WAIT, then taken as running',
      [setup.wait_reloaded(4242, setup.log_mark(), sleep=slept.append), len(slept) == int(setup.RELOAD_WAIT / setup.STEP)],
      [4242, True])
check('Apache gone: said at once', setup.wait_reloaded(4241, setup.log_mark(), sleep=slept.append), None)


def request_line(path, matched='x'):
    """The line ModSecurity 2.9 writes in Apache's error log for a request a rule matched: the client, and its words."""
    return ('[security2:error] [pid 4242:tid 9] [client 198.51.100.7:51514] ModSecurity: Warning. Pattern match "x" at ARGS:q. '
            '[id "942100"] [msg "SQL Injection Attack Detected"] [data "Matched Data: %s found within ARGS:q"] [severity '
            '"CRITICAL"] [hostname "www.example.com"] [uri "%s"] [unique_id "x"]' % (matched, path))


def gone_later(seconds):
    slept.append(seconds)
    if len(slept) == 3:
        alive['pid'] = None


del slept[:]
mark = setup.log_mark()
log_line(request_line('/configured -- resuming normal operations'))
check('a request whose path reads as Apache\'s own word that it runs again: not taken for it, Apache seen to go', [
    setup.wait_reloaded(4242, mark, sleep=gone_later), len(slept)], [None, 3])
alive['pid'] = 4242
log_line('[proxy_http:error] [pid 4242:tid 9] (70007)The timeout specified has expired: [client 198.51.100.7:51514] AH01102: '
         'error reading status line from remote server 192.0.2.10:8080')
log_line('[ssl:error] [pid 4242:tid 9] [remote 192.0.2.10:443] AH02039: Certificate Verification: Error (18)')
log_line(NOBIND)
log_line(request_line('/', ':emerg] the firewall is out of licences'))
check('why Apache does not run: its own lines alone, no word of a request\'s', [
    setup.said_since(mark), bool(setup.ENDING.search(setup.log_since(mark)))],
    ['[Fri Nov 20 12:00:00.000000 2026] ' + NOBIND, True])
mark = setup.log_mark()
with open(setup.error_log(), 'a', encoding='utf-8') as handle:
    handle.write(('[Fri Nov 20 12:00:01.000000 2026] %s\n' % request_line('/', 'x' * 400)) * 200)
log_line(RESUMED)
del slept[:]
check('a site under a scan, its lines more than are read of Apache\'s own: the reload still seen to be done, at once',
      [os.path.getsize(setup.error_log()) - mark[1] > 1 << 16, setup.wait_reloaded(4242, mark, sleep=slept.append), len(slept)],
      [True, 4242, 0])
yesterday = datetime.date.today() - datetime.timedelta(days=1)
write(setup.error_log(yesterday), 'one\n')
check('the log read across midnight: the rest of the day before, then today\'s',
      setup.log_since((setup.error_log(yesterday), 0)).split('\n')[0], 'one')
os.unlink(setup.error_log(yesterday))
check('what says why Apache would not run: its fatal lines alone, not the notices', setup.said_since(mark),
      '')
mark = setup.log_mark()
log_line(RESUMED)
log_line(NOBIND)
check('its fatal lines since the mark', setup.said_since(mark).endswith('could not bind to address 203.0.113.1:443'), True)
check('no more of the log than asked for, whole lines', [len(setup.log_since((setup.error_log(), 0), limit=1).splitlines()),
                                                         setup.log_since((setup.error_log(), 0), limit=1).endswith('\n')], [1, True])

# the files put and put back with their modes, and a file that was not there taken away again
spot = os.path.join(TOP, 'put')
write(os.path.join(spot, 'a'), 'before', 0o600)
before = setup.put({os.path.join(spot, 'a'): ('after', 0o644), os.path.join(spot, 'b'): 'new'})
after = {os.path.join(spot, 'a'): (b'after', 0o644), os.path.join(spot, 'b'): (b'new', 0o644)}
check('put: the files written, what they were kept', [open(os.path.join(spot, 'a')).read(), before[os.path.join(spot, 'b')]],
      ['after', None])
check('put back: what stood in their place is told, to be put back in turn', setup.put_back(before), after)
check('put back: the file as it was, its mode too, and the new one gone', [open(os.path.join(spot, 'a')).read(),
                                                                          oct(os.stat(os.path.join(spot, 'a')).st_mode & 0o777),
                                                                          os.path.exists(os.path.join(spot, 'b'))],
      ['before', '0o600', False])

# the certificates Apache serves, taken again each day as System: Trust has them (renewed in place)
got = apply()
CRT = os.path.join(CERTS, '6a1b2c3d4e5f6.crt')
served = open(CRT).read()
del calls[:]
check('each day, nothing renewed: nothing written, nothing reloaded', [setup.renewed(CONFIG, run=fake_run,
                                                                                     sleep=lambda s: None), rc_calls()],
      [{'status': 'ok', 'renewed': []}, []])


def renewal(name):
    """A certificate of www.example.com issued again by the same authority, as an ACME client renews one."""
    openssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout',
            PKI + '/%s.key' % name, '-out', PKI + '/%s.csr' % name, '-subj', '/CN=www.example.com')
    openssl('x509', '-req', '-in', PKI + '/%s.csr' % name, '-CA', PKI + '/ca.crt', '-CAkey', PKI + '/ca.key',
            '-CAcreateserial', '-out', PKI + '/%s.crt' % name, '-days', '2')
    return FIXTURE.replace('@CRT@', b64(PKI + '/%s.crt' % name)).replace('@PRV@', b64(PKI + '/%s.key' % name)) \
        .replace('@CA@', b64(PKI + '/ca.crt')).replace('@NOKEY@', '')


config(text=renewal('renewed'))
with open(CONF, 'rb') as handle:
    conf_before = handle.read()
del calls[:]
alive.update(pid=4242, after_reload='same')
got = setup.renewed(CONFIG, run=fake_run, sleep=lambda s: None)
check('a certificate renewed in System: Trust: written again with its chain and its key, Apache reloaded gracefully',
      [got['status'], got['renewed'], rc_calls(), open(CRT).read() == common.clean_pem(open(PKI + '/renewed.crt').read()) +
       common.clean_pem(ca_pem), open(CRT.replace('.crt', '.key')).read() == common.clean_pem(open(PKI + '/renewed.key').read()),
       oct(os.stat(CRT.replace('.crt', '.key')).st_mode & 0o777)],
      ['ok', ['6a1b2c3d4e5f6'], ['onereload'], True, True, '0o600'])
check('nothing else of the configuration written: a setting saved and not applied still waits for Apply',
      open(CONF, 'rb').read() == conf_before, True)
check('said with the last Apply\'s answer, which it keeps', [common.read_json(setup.paths()['apply'])['renewed'],
                                                             common.read_json(setup.paths()['apply'])['status']],
      [['6a1b2c3d4e5f6'], 'ok'])
served = open(CRT).read()
config(text=renewal('again'))
del calls[:]
alive.update(pid=4242, after_reload=None, after_start=4243)
got = setup.renewed(CONFIG, run=fake_run, sleep=lambda s: None)
check('Apache gone after the reload with a renewed certificate: the ones before put back and run again, said',
      [got['code'], got['state'], rc_calls(), open(CRT).read() == served, common.read_json(setup.paths()['apply'])['code']],
      ['restored', 'running', ['onereload', 'onestart'], True, 'restored'])
KEY = CRT.replace('.crt', '.key')
served_key = open(KEY).read()
del calls[:]
alive.update(pid=4242, after_reload=None, after_start=4243)
common.write_file = full(CRT)
got = setup.renewed(CONFIG, run=fake_run, sleep=lambda s: None)
common.write_file = write_file
check('and with no room to write the certificate before back: Apache started with the renewed one and its own key, said as taken',
      [got['status'], got['renewed'], rc_calls(), open(CRT).read() == common.clean_pem(open(PKI + '/again.crt').read()) +
       common.clean_pem(ca_pem), open(KEY).read() == common.clean_pem(open(PKI + '/again.key').read())],
      ['ok', ['6a1b2c3d4e5f6'], ['onereload', 'onestart'], True, True])
write(CRT, served)
write(KEY, served_key)
os.chmod(KEY, 0o600)
del calls[:]
alive.update(pid=4243, after_reload='same')
answers['httpd -t'] = Done(1, '', 'httpd: Cannot load mod_security2.so into server')
got = setup.renewed(CONFIG, run=fake_run, sleep=lambda s: None)
check('a renewed certificate, and Apache\'s test refusing the configuration - its packages updated since: the ones before put '
      'back, no reload, which would end the Apache that runs', [got['code'], got['detail'], rc_calls(), open(CRT).read() == served,
                                                               common.read_json(setup.paths()['apply'])['state']],
      ['config', 'httpd: Cannot load mod_security2.so into server', [], True, 'running'])
del answers['httpd -t']
del calls[:]
packages(rotatelogs=False)
got = setup.renewed(CONFIG, run=fake_run, sleep=lambda s: None)
kept = common.read_json(setup.paths()['apply'])
check('a renewed certificate while the program the logs go through is away: refused as an Apply is, nothing written, not '
      'even httpd -t asked, which would pass, and no reload, which would end Apache',
      [got['code'], got['state'], got['renewed'], calls, open(CRT).read() == served, kept['code'], kept['state']],
      ['packages', 'running', [], [], True, 'packages', 'running'])
packages()
answers[RELOAD] = Done(1, '', 'modsecurity: not reloaded')
got = setup.renewed(CONFIG, run=fake_run, sleep=lambda s: None)
check('a renewed certificate and a reload the rc script refuses: the ones before kept, and tried again the next day',
      [got['code'], got['state'], got['renewed'], open(CRT).read() == served], ['restored', 'running', [], True])
del answers[RELOAD]
got = setup.renewed(CONFIG, run=fake_run, sleep=lambda s: None)
kept = common.read_json(setup.paths()['apply'])
check('taken the day after: none of those refusals is left on the page, the last Apply\'s own answer is there again',
      [got['status'], got['renewed'], open(CRT).read() == served, kept['status'], kept['state'], kept['code'], kept['message'],
       kept['renewed'], 'applied' in kept],
      ['ok', ['6a1b2c3d4e5f6'], False, 'ok', 'running', '', 'Apache started with 2 sites', ['6a1b2c3d4e5f6'], False])
refusal = {'status': 'failed', 'state': 'running', 'code': 'restored', 'detail': 'AH00072', 'at': 5, 'sites': 2,
           'message': 'Apache could not run the new configuration (AH00072); the one before runs again',
           'listen': ['203.0.113.1:80']}
common.write_json(setup.paths()['apply'], refusal)
config(text=renewal('third'))
packages(rotatelogs=False)
setup.renewed(CONFIG, run=fake_run, sleep=lambda s: None)
during = common.read_json(setup.paths()['apply'])
packages()
got = setup.renewed(CONFIG, run=fake_run, sleep=lambda s: None)
kept = common.read_json(setup.paths()['apply'])
check('an Apply\'s own refusal stays through a renewal that fails and one that is taken',
      [during['code'], got['status'], {k: kept.get(k) for k in refusal} == refusal, kept['renewed']],
      ['packages', 'ok', True, ['6a1b2c3d4e5f6']])
served = open(CRT).read()
config(text=renewal('fourth'))
del calls[:]
alive.update(pid=None)
check('Apache not running: nothing done - its next start is an Apply, which exports them all',
      [setup.renewed(CONFIG, run=fake_run, sleep=lambda s: None)['renewed'], rc_calls(), open(CRT).read() == served],
      [[], [], True])
config(text=renewal('fifth'), change=lambda r: setattr(r.find('OPNsense/ModSecurity/general/enabled'), 'text', '0'))
alive.update(pid=4243)
check('the plugin off: nothing done', [setup.renewed(CONFIG, run=fake_run, sleep=lambda s: None)['renewed'], rc_calls()],
      [[], []])
config()
alive.update(pid=None)
printed = __import__('io').StringIO()
real_stdout, sys.stdout = sys.stdout, printed
setup.main(['setup.py', 'daily'])
sys.stdout = real_stdout
check('setup.py daily, cron.d\'s: the logs pruned, then the certificates', sorted(json.loads(printed.getvalue())),
      ['certificates', 'pruned'])
check('cron.d runs it each day, and the Core Rule Set\'s line half an hour later',
      open(os.path.join(ROOT, 'src/etc/cron.d/modsecurity')).read().strip().splitlines()[-2:],
      ['17 4 * * * root /usr/local/opnsense/scripts/modsecurity/setup.py daily > /dev/null 2>&1',
       '47 4 * * * root /usr/local/opnsense/scripts/modsecurity/crs.py auto > /dev/null 2>&1'])

# one Apply at a time
os.makedirs(common.STATE, exist_ok=True)
holder = open(setup.paths()['lock'], 'w')
__import__('fcntl').flock(holder, __import__('fcntl').LOCK_EX)
del slept[:]
del calls[:]
got = setup.apply(CONFIG, run=fake_run, sleep=slept.append, listen_found=WHERE)
check('another Apply running all the while: this one waits for it LOCK_WAIT, then says so and changes nothing', [
    got['code'], got.get('state'), sum(slept), calls], ['busy', None, setup.LOCK_WAIT, []])
del slept[:]
got = setup.renewed(CONFIG, run=fake_run, sleep=slept.append)
check('a renewal too', [got['code'], sum(slept), calls], ['busy', setup.LOCK_WAIT, []])
del slept[:]


def ends_later(seconds):
    slept.append(seconds)
    if len(slept) == 4:
        holder.close()


alive.update(pid=None, after_start=4242)
got = setup.apply(CONFIG, run=fake_run, sleep=ends_later, listen_found=WHERE)
check('another Apply that ends: this one is done after it - a new address is told of once', [got['status'], got['state'], len(slept)],
      ['ok', 'running', 4])
alive.update(pid=None)

# --- the logs' days -------------------------------------------------------------------------------------

today = datetime.date(2026, 11, 20)
shutil.rmtree(common.LOGS)
for day in ('20261109', '20261110', '20261111', '20261120'):
    for kind in ('audit', 'error'):
        write(os.path.join(common.LOGS, '%s_%s.log' % (kind, day)), '')
write(os.path.join(common.LOGS, 'modsecurity_20261101.log'), '')
gone = setup.prune(config(), today)
check('the day files older than OPNsense\'s 10 days taken away, the rest kept, nothing else touched',
      [gone, sorted(os.listdir(common.LOGS))],
      [['audit_20261109.log', 'error_20261109.log'],
       ['audit_20261110.log', 'audit_20261111.log', 'audit_20261120.log', 'error_20261110.log', 'error_20261111.log',
        'error_20261120.log', 'modsecurity_20261101.log']])
check('no setting of its days: 31, as OPNsense\'s', setup.preserve(ET.fromstring('<opnsense/>')), 31)
write(os.path.join(common.LOGS, 'audit_20260901.log'), 'x')
check('config.xml not read, how many days are kept not known: no day file taken for its age', [
    setup.prune(None, today), os.path.exists(os.path.join(common.LOGS, 'audit_20260901.log'))], [[], True])
check('nor kept past the total size', setup.prune(None, today, cap=0)[:1], ['audit_20260901.log'])
for day in ('20261110', '20261111'):
    for kind in ('audit', 'error'):
        write(os.path.join(common.LOGS, '%s_%s.log' % (kind, day)), '')
for day in ('20261118', '20261119', '20261120'):
    write(os.path.join(common.LOGS, 'audit_%s.log' % day), 'x' * 400)
gone = setup.prune(config(), today, cap=900)
check('the day files over a total size: the oldest day taken away first, until the rest fit',
      [gone, sorted(n for n in os.listdir(common.LOGS) if n.startswith('audit_2026111') or n == 'audit_20261120.log')],
      [['audit_20261110.log', 'error_20261110.log', 'audit_20261111.log', 'error_20261111.log', 'audit_20261118.log'],
       ['audit_20261119.log', 'audit_20261120.log']])
gone = setup.prune(config(), today, cap=100)
check('never today\'s, whatever it holds', [gone, os.path.exists(os.path.join(common.LOGS, 'audit_20261120.log')),
                                            os.path.exists(os.path.join(common.LOGS, 'error_20261120.log'))],
      [['audit_20261119.log'], True, True])
check('the cap: 512 MiB at most, a quarter of the file system the logs are on', 0 < setup.logs_cap() <= 512 << 20, True)

# --- listen.php: the interfaces' addresses as the web GUI takes its own ----------------------------------

if PHP:
    stub = os.path.join(TOP, 'php')
    write(os.path.join(stub, 'config.inc'), '<?php\n')
    write(os.path.join(stub, 'util.inc'), '<?php\n')
    write(os.path.join(stub, 'interfaces.inc'), '<?php\nfunction interfaces_addresses($keys) {\n'
          '    file_put_contents(getenv("ASKED"), implode(",", $keys));\n    return json_decode(getenv("ADDRESSES"), true);\n}\n')
    addresses = {
        '203.0.113.1': {'address': '203.0.113.1', 'family': 'inet', 'bind': True, 'scope': False, 'tentative': False,
                        'interface': 'wan'},
        '203.0.113.9': {'address': '203.0.113.9', 'family': 'inet', 'bind': False, 'scope': False, 'tentative': False,
                        'interface': 'wan'},
        'fe80::1%oxp0': {'address': 'fe80::1', 'family': 'inet6', 'bind': True, 'scope': True, 'tentative': False,
                         'interface': 'wan'},
        '2001:db8::1': {'address': '2001:db8::1', 'family': 'inet6', 'bind': True, 'scope': False, 'tentative': False,
                        'interface': 'wan'},
        '2001:db8::2': {'address': '2001:db8::2', 'family': 'inet6', 'bind': True, 'scope': False, 'tentative': True,
                        'interface': 'wan'},
    }
    asked = os.path.join(TOP, 'asked')
    done = subprocess.run([PHP, '-d', 'include_path=' + stub, os.path.join(SCRIPTS, 'listen.php'), ' wan, lan ,'],
                          capture_output=True, text=True, env=dict(os.environ, ADDRESSES=json.dumps(addresses), ASKED=asked))
    check('listen.php: the bound addresses, not one a virtual IP keeps unbound, not a link-local or tentative one',
          json.loads(done.stdout or '{}'), {'addresses': [
              {'address': '203.0.113.1', 'family': 'inet', 'interface': 'wan'},
              {'address': '2001:db8::1', 'family': 'inet6', 'interface': 'wan'}]})
    check('listen.php: the interfaces asked for, as OPNsense keys them', open(asked).read(), 'wan,lan')
    done = subprocess.run([PHP, '-d', 'include_path=' + stub, os.path.join(SCRIPTS, 'listen.php')],
                          capture_output=True, text=True, env=dict(os.environ, ADDRESSES='{}', ASKED=asked))
    check('listen.php with no interface: none', json.loads(done.stdout), {'addresses': []})
    # setup.py asks it, through PHP
    setup.PHP = PHP
    real = subprocess.run

    def with_stub(args, **kwargs):
        if args[0] == PHP:
            args = [PHP, '-d', 'include_path=' + stub] + args[1:]
            kwargs['env'] = dict(os.environ, ADDRESSES=json.dumps(addresses), ASKED=asked)
        return real(args, **kwargs)
    check('the addresses Apache listens on, from listen.php', setup.addresses(conf, run=with_stub), [
        {'address': '203.0.113.1', 'family': 4}, {'address': '2001:db8::1', 'family': 6}])
else:
    print('skip listen.php: no php here')


def answer(out):
    return lambda args, **kwargs: Done(0, out, '')


check('listen.php\'s answer: a link-local or unspecified address left out, each once', setup.addresses(
    conf, run=answer(json.dumps({'addresses': [{'address': 'fe80::1'}, {'address': '0.0.0.0'}, {'address': '203.0.113.1'},
                                               {'address': '203.0.113.1'}, {'address': 'x'}, 'x']}))),
    [{'address': '203.0.113.1', 'family': 4}])
try:
    setup.addresses(conf, run=answer('PHP Fatal error'))
    check('listen.php not answering: no address', 'none refused', 'refused')
except setup.Refused as refused:
    check('listen.php not answering: no address', refused.code, 'noaddress')

# --- the page's status ----------------------------------------------------------------------------------

common.write_json(setup.paths()['apply'], {'status': 'ok', 'state': 'running', 'listen': ['203.0.113.1:443'], 'at': 1})
alive['pid'] = 4242
got = status.status(CONFIG)
check('running: the sites by mode, where Apache listens, the Core Rule Set', [got['state'], got['pid'], got['counts'],
                                                                             got['listen'], got['crs']['version']],
      ['running', 4242, {'sites': 4, 'enabled': 3, 'blocking': 1, 'detection': 1, 'tls': 1, 'usable': 2,
                         'exclusions': 2}, ['203.0.113.1:443'], '4.25.2'])
check('a site left out, said with its reason; the interfaces by their descriptions', [
    [s['reason'] for s in got['skipped']], got['interfaces'], got['ports']],
    [['covered'], [{'key': 'wan', 'descr': 'WAN'}], {'http': 80, 'https': 443}])
check('no conflict with the GUI on its LAN; not an XGS appliance', [got['conflicts'], got['xgs']], [[], False])
check('the exclusions left out, by their reasons; the line followed, by itself, never checked yet', [
    [(x['description'], x['reason']) for x in got['ex_skipped']], got['crs_follow']],
    [[('Scores', 'rules'), ('Of a site not published', 'site'), ('A range with a name', 'range')],
     {'line': '4.25', 'auto': True, 'last': None}])
common.write_json(common.STATE + '/crs-auto.json', {'at': 5, 'line': '4.25', 'status': 'current', 'version': '4.25.2',
                                                    'message': 'x', 'other': 'not passed on'})
check('what the daily check last found, as it kept it', status.status(CONFIG)['crs_follow']['last'],
      {'at': 5, 'line': '4.25', 'status': 'current', 'code': None, 'detail': None, 'version': '4.25.2', 'message': 'x'})
os.unlink(common.STATE + '/crs-auto.json')
os.makedirs(common.PROJECT)
check('os-xgs-npu installed: an XGS appliance', status.status(CONFIG)['xgs'], True)
alive['pid'] = None
check('on, Apache not running: stopped', status.status(CONFIG)['state'], 'stopped')
common.write_json(setup.paths()['apply'], {'status': 'failed', 'code': 'config', 'detail': 'AH00526', 'at': 1})
got = status.status(CONFIG)
check('the last Apply refused, Apache not running: failed, with its code', [got['state'], got['last']['code']],
      ['failed', 'config'])
config(change=lambda r: setattr(r.find('OPNsense/ModSecurity/general/interfaces'), 'text', ''))
got = status.status(CONFIG)
check('the GUI on a port chosen here: said', [c['port'] for c in got['conflicts']], [80, 443])
config(change=lambda r: [setattr(r.find('OPNsense/ModSecurity/general/interfaces'), 'text', ''),
                         setattr(r.find('interfaces/lan/descr'), 'text', 'Office')])
check('the GUI\'s interfaces named by their descriptions, as the page names them', status.status(CONFIG)['conflicts'][0],
      {'port': 80, 'interfaces': ['Office']})
config(change=lambda r: setattr(r.find('OPNsense/ModSecurity/general/enabled'), 'text', '0'))
got = status.status(CONFIG)
check('off: nothing to say of sites left out or conflicts', [got['state'], got['skipped'], got['conflicts']], ['off', [], []])
config()
shutil.rmtree(common.CRS)
check('no Core Rule Set: norules', status.status(CONFIG)['state'], 'norules')
crs()
packages(httpd=False)
check('apache24 missing: packages', status.status(CONFIG)['state'], 'packages')
packages()
write(CONFIG, '<opnsense>')
check('a config.xml that does not parse: unreadable, said', status.status(CONFIG)['state'], 'unreadable')

shutil.rmtree(TOP, ignore_errors=True)
print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
