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
"""The Web Application Firewall's Apply: its own Apache, given the sites of its Sites tab.

    setup.py apply     the page's Apply, and the boot's: off - Apache stopped; on - the configuration
                       written from config.xml, tested by Apache, and Apache started or reloaded with
                       it; a JSON answer, kept in /var/db/os-modsecurity/apply.json for the page
    setup.py render    the configuration Apply would write, printed; nothing written, nothing run
    setup.py prune     the log files older than OPNsense keeps its own logs (System: Settings: Logging,
                       31 days by default) taken away - at each Apply, and each day (daily)
    setup.py daily     cron.d's, each day: prune, then the certificates Apache serves as System: Trust has
                       them now - one renewed is written again and Apache reloaded with it (renewed())
    setup.py enabled   {"enabled": ..., "read": ...} - for the installer and the package's scripts

What Apply writes, in /usr/local/etc/os-modsecurity: httpd.conf and modsecurity.conf, rendered from the
plugin's templates (templates/OPNsense/ModSecurity) with Jinja2 as configd renders OPNsense's own, and
each site's certificate of System: Trust with its chain and key (certs/). Apache runs it as its own
instance - its pid file /var/run/modsecurity.pid - never the apache24 package's configuration. Before
Apache reads it, `httpd -t` tests it: what it refuses is put back as it was, and Apache goes on with what
it had. `httpd -t` parses; it does not bind or load a certificate. So the files before - the two and the
certificates - are kept until Apache runs the new ones: a graceful restart Apache does not survive (a port
another program holds) puts them back and starts Apache with them again, or with the new ones where those do
not start or have no room to be written; where neither does, and where Apache was not running and its start
fails, they are in place, as far as there is room, and Apache is stopped. The self-check asks whether an Apply
would start Apache now by the same steps, in a directory of its own (trial()). A setting that cannot be served
is refused and said, never changed: the web GUI on a port chosen here (how to move the GUI is said, and the
plugin never moves it), no Core Rule Set, no address to listen on, one port for both kinds. A site that fails
its checks (common.check_sites) is left out and named.

Nothing here changes the firewall's rules: a site reached from another network needs a rule there that
passes its port to this firewall, which the owner makes.
"""

import datetime
import fcntl
import ipaddress
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATES = '/usr/local/opnsense/service/templates/OPNsense/ModSecurity'
LISTEN_PHP = os.path.join(HERE, 'listen.php')
PHP = '/usr/local/bin/php'

# Apache's modules this configuration loads, each from its file in libexec/apache24 - by need: TLS only
# where a site has a certificate or an HTTPS backend, the redirect to HTTPS only where a site has one.
# mod_reqtimeout always, as Apache's own httpd.conf loads it: a request's headers and body read within
# bounds, or a client sending a header line a minute keeps a worker as long as it likes.
ALWAYS = (('authz_core_module', 'mod_authz_core.so'), ('unixd_module', 'mod_unixd.so'),
          ('unique_id_module', 'mod_unique_id.so'), ('headers_module', 'mod_headers.so'),
          ('proxy_module', 'mod_proxy.so'), ('proxy_http_module', 'mod_proxy_http.so'),
          ('reqtimeout_module', 'mod_reqtimeout.so'))
TLS = (('socache_shmcb_module', 'mod_socache_shmcb.so'), ('ssl_module', 'mod_ssl.so'))
REDIRECT = (('rewrite_module', 'mod_rewrite.so'),)
# The MPM: event where there is one, as OPNsense's package has it, else worker, else prefork.
MPMS = (('mpm_event_module', 'mod_mpm_event.so', 'event'), ('mpm_worker_module', 'mod_mpm_worker.so', 'worker'),
        ('mpm_prefork_module', 'mod_mpm_prefork.so', 'prefork'))

# The site rules' ids: 19001 for the first site (httpd.conf; 19000 is modsecurity.conf's), 19899 at most.
RULE_BASE = 19000
SITES_MAX = 899
# The exclusions' rules: 18001 for the first, 18999 at most.
EXCLUSION_BASE = 18000
EXCLUSIONS_MAX = 999

# How long Apache is given to come up after a start, and to finish a graceful restart after a reload. Each
# wait ends as soon as Apache shows it is done - its pid file written after it bound; its MPM's "resuming
# normal operations" in its log after the mark - or that it is not: gone, or a fatal line in its log. The
# Core Rule Set is parsed again at either; how long that takes on the XGS 136 is not measured yet.
START_WAIT = 30.0
RELOAD_WAIT = 30.0
STEP = 0.25
# A start or a graceful restart done: the MPM's notice (httpd.conf's LogLevel asks for the MPM's notices);
# what says why Apache would not run; and what says it is ending now.
RESUMED = re.compile(r'configured -- resuming normal operations')
FATAL = re.compile(r':(emerg|alert|crit|error)\]')
ENDING = re.compile(r':(emerg|alert)\]')
# A line Apache logs of a request or a connection names its client, or the backend it is to, before its message;
# a line of Apache's own names neither.
REQUEST = re.compile(rb' \[(?:client|remote) ')
# Old children of a graceful restart Apache did not survive may hold its ports a moment: waited for before
# the configuration before is started again.
GONE_WAIT = 10.0
# An Apply asked for while another one, or an install of the Core Rule Set, holds the lock waits for it this long:
# OPNsense tells of a new address once ('newwanip'), and nobody asks for its Apply again.
LOCK_WAIT = 30.0

LOG_DAY = re.compile(r'(audit|error)_([0-9]{8})\.log\Z')
KEEP_DAYS = 31
# The day files are kept under a total size too: with /var/log in memory (System: Settings: Miscellaneous)
# a busy site in Detection only would fill it before OPNsense's days pass. The smaller of 512 MiB and a
# quarter of the file system they are on; the oldest days go first, never today's.
LOGS_MAX = 512 << 20
LOGS_SHARE = 4

MESSAGES = {
    'packages': 'apache24 and ap24-mod_security are not installed',
    'norules': 'the Core Rule Set is not installed',
    'gui': 'the web GUI listens on a port chosen here',
    'noaddress': 'the interfaces chosen have no address to listen on now',
    'module': 'Apache has no module the configuration needs',
    'certificate': "a site's certificate is not in System: Trust with its private key",
    'sameport': 'HTTP and HTTPS need a port each',
}
# those its owner corrects: the page names them. Corrected there - the rules installed, another port or certificate
# chosen - the Apply that takes it starts Apache; corrected elsewhere in OPNsense - the web GUI's port moved, the
# certificate put back in System: Trust - an Apply on the page does, or the next boot's.
SETTINGS = ('norules', 'gui', 'certificate', 'sameport')
# an Apply's answer on the page, which a renewal that fails writes over and the next that succeeds puts back
ANSWER = ('at', 'status', 'state', 'code', 'detail', 'message', 'listen')


def paths():
    """The files Apply writes, by the module values of common (the tests point them elsewhere)."""
    return {'conf': common.ETC + '/httpd.conf', 'msconf': common.ETC + '/modsecurity.conf',
            'certs': common.ETC + '/certs', 'apply': common.STATE + '/apply.json',
            'lock': common.STATE + '/apply.lock', 'crs': common.CRS + '/current',
            'crs_state': common.CRS + '/installed.json'}


class Refused(Exception):
    """What stops an Apply, by a code the page says in its own language, and the detail after it."""

    def __init__(self, code, detail='', **more):
        super().__init__(code)
        self.code = code
        self.detail = detail
        self.more = more


def render(name, context, templates=None):
    """A template of the plugin, rendered with the context given (Jinja2, as configd renders OPNsense's
    own: blocks trimmed, nothing escaped - every value is checked before it is here)."""
    import jinja2
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(templates or TEMPLATES), trim_blocks=True,
                             lstrip_blocks=True, keep_trailing_newline=True, autoescape=False,
                             undefined=jinja2.StrictUndefined)
    return env.get_template(name).render(**context)


def security2():
    """ModSecurity's module where the package laid it down, or None."""
    return next((path for path in common.SECURITY2 if os.path.isfile(path)), None)


def packaged():
    """Whether Apache, the program its logs go through and ModSecurity's module are where the packages lay them."""
    return os.path.isfile(common.HTTPD) and security2() is not None and os.path.isfile(common.ROTATELOGS)


def modules(needed):
    """[{name, path}] of the modules asked for, and the files of those Apache does not have."""
    found, missing = [], []
    for name, filename in needed:
        path = os.path.join(common.MODULES, filename)
        if os.path.isfile(path):
            found.append({'name': name, 'path': path})
        else:
            missing.append(filename)
    return found, missing


def mpm():
    for name, filename, kind in MPMS:
        path = os.path.join(common.MODULES, filename)
        if os.path.isfile(path):
            return {'name': name, 'path': path, 'kind': kind}
    return None


def crs_folder():
    """The Core Rule Set's own directory, crs/<version>, as crs/current points at it: Apache's configuration
    names that, never current, so the configuration before - put back when Apache does not run a new one -
    keeps the rules it ran with, whatever an install made current since (crs.py keeps every version a
    configuration on disk names)."""
    return os.path.realpath(paths()['crs'])


def crs_installed():
    """The Core Rule Set in use - its installed.json, written by crs.py - when its directory is there
    with its setup and its rules; else None."""
    found = common.read_json(paths()['crs_state'])
    folder = paths()['crs']
    if not found.get('version') or not os.path.isfile(os.path.join(folder, 'crs-setup.conf')) or \
            not os.path.isdir(os.path.join(folder, 'rules')):
        return None
    return found


def addresses(conf, run=subprocess.run):
    """Where Apache listens: every address (0.0.0.0 and ::) where no interface is chosen; else each
    chosen interface's addresses as OPNsense's web GUI takes its own (listen.php: interfaces_addresses(),
    an address marked not to be bound left out, and a tentative or link-local IPv6 one). [{'address',
    'family'}]; Refused('noaddress') when the interfaces chosen have none now."""
    if not conf['interfaces']:
        return [{'address': '0.0.0.0', 'family': 4}, {'address': '::', 'family': 6}]
    try:
        done = run([PHP, LISTEN_PHP, ','.join(conf['interfaces'])], capture_output=True, text=True,
                   timeout=30, check=False)
        found = json.loads(done.stdout or '{}')
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        raise Refused('noaddress', str(error)) from error
    out = []
    for item in found.get('addresses', []) if isinstance(found, dict) else []:
        try:
            ip = ipaddress.ip_address(str(item.get('address', '') if isinstance(item, dict) else ''))
        except ValueError:
            continue
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            continue
        entry = {'address': ip.compressed, 'family': ip.version}
        if entry not in out:
            out.append(entry)
    if not out:
        raise Refused('noaddress', ','.join(conf['interfaces']))
    return out


def listen_lines(found, ports):
    """[{text, proto}] for each port and address: 192.0.2.1:443, [2001:db8::1]:443."""
    out = []
    for number, proto in ports:
        for item in found:
            host = item['address'] if item['family'] == 4 else '[%s]' % item['address']
            out.append({'text': '%s:%d' % (host, number), 'proto': proto})
    return out


def cert_paths(folder, refid):
    return {'crt': os.path.join(folder, refid + '.crt'), 'key': os.path.join(folder, refid + '.key')}


def server_names(site):
    """(ServerName, [ServerAlias]) of a site: Apache takes a wildcard in ServerAlias only, so the
    ServerName is its first name that is none - or, where every name is one, a name of the reserved
    .invalid domain no request asks for - and every other name an alias."""
    exact = [n for n in site['names'] if not n.startswith('*.')]
    first = exact[0] if exact else 'site-%s.invalid' % site['uuid'][:8].lower()
    return first, [n for n in site['names'] if n != first]


def site_context(usable, conf, certs):
    """Each usable site as the template takes it, in the order of the Sites tab. Its methods and content
    types only where they are not the Core Rule Set's own, and its body limits only where it has its own: a
    site with none of its own is written without them."""
    out = []
    for index, site in enumerate(usable, start=1):
        names = site['names']
        servername, aliases = server_names(site)
        cert = certs.get(site['certificate']) if site['tls'] else None
        http = None
        if conf['http_port']:
            http = 'redirect' if site['tls'] else 'serve'
        given = site.get('methods') or list(common.CRS_METHODS)
        further = site.get('content_types') or []
        out.append({
            'methods': ' '.join(given) if given != list(common.CRS_METHODS) else '',
            'content_types': ' '.join('|%s|' % t for t in list(common.CRS_CONTENT_TYPES) + further) if further else '',
            'body': site['body_limit'] * 1048576 if site.get('body_limit') else None,
            'body_nofiles': site['body_nofiles'] * 1024 if site.get('body_nofiles') else None,
            'uuid': site['uuid'], 'rule': RULE_BASE + index, 'servername': servername, 'aliases': aliases,
            'rx': common.server_name_rx(names), 'engine': common.MODES[site['mode']],
            'paranoia': site['paranoia'], 'http': http, 'https': bool(cert),
            'crt': cert['crt'] if cert else '', 'key': cert['key'] if cert else '',
            'url': site['parsed']['url'], 'tls_backend': site['parsed']['tls'], 'verify': site['verify'],
            'https_suffix': '' if conf['https_port'] == 443 else ':%d' % (conf['https_port'] or 0),
        })
    return out


def exclusion_context(usable):
    """Each exclusion as the template takes it, in the order of the Exclusions tab: its rule's id, its site's
    names as the paranoia rules match them, its path, and ModSecurity's ctl actions - the rules taken away from
    the request, or a target taken off each of them."""
    out = []
    for index, item in enumerate(usable, start=1):
        if item['target']:
            target = '%s:%s' % (common.TARGETS[item['target_type']], item['target'])
            ctl = ['ctl:ruleRemoveTargetById=%d;%s' % (first, target) for first, _ in item['ids']]
        else:
            ctl = ['ctl:ruleRemoveById=%s' % (str(first) if first == last else '%d-%d' % (first, last))
                   for first, last in item['ids']]
        out.append({'uuid': item['uuid'], 'rule': EXCLUSION_BASE + index, 'rx': common.server_name_rx(item['names']),
                    'path': item['path'], 'path_op': path_operator(item['path']), 'ctl': ','.join(ctl)})
    return out


def path_operator(path):
    """ModSecurity's operator for an exclusion's path: the requests to that path and under it. A path that ends
    in / is a directory, every path in it taken (@beginsWith); any other is the path itself and those under it as a
    directory - /q and /q/..., never /qx or /query, which merely start with its letters (2026-11-22, the XGS 136:
    an exclusion a row's Exclude made for /q took the rule away from /qx too). '' for none. The path holds only
    common.PATH's characters, of which the dot alone means anything to a regular expression."""
    if not path:
        return ''
    if path.endswith('/'):
        return '@beginsWith ' + path
    return '@rx ^' + path.replace('.', '\\.') + '(?:/|$)'


def plan(root, conf, entries, listen_found=None, run=subprocess.run):
    """Everything Apply needs before it writes: a dict of the facts, or Refused when a setting cannot be
    served. listen_found: the addresses, where the caller has them already."""
    if not packaged():
        raise Refused('packages')
    crs = crs_installed()
    if crs is None:
        raise Refused('norules')
    if conf['http_port'] and conf['http_port'] == conf['https_port']:
        # one port read twice - 080 and 80 too, which the model compares as numbers now: two Listen lines
        raise Refused('sameport')
    conflicts = common.gui_conflicts(common.webgui(root), [conf['http_port'], conf['https_port']],
                                     conf['interfaces'])
    if conflicts:
        raise Refused('gui', ','.join(str(c['port']) for c in conflicts), conflicts=conflicts)
    usable, skipped = common.check_sites(conf, entries, root)
    if len(usable) > SITES_MAX:
        skipped.extend({'uuid': s['uuid'], 'description': s['description'], 'names': s['names'],
                        'reason': 'many', 'detail': ''} for s in usable[SITES_MAX:])
        usable = usable[:SITES_MAX]
    if not usable:
        raise Refused('nosite', skipped=skipped)
    excluded, ex_skipped = common.check_exclusions(usable, common.exclusions(root), entries)
    if len(excluded) > EXCLUSIONS_MAX:
        ex_skipped.extend({'uuid': e['uuid'], 'description': e['description'], 'names': e['names'], 'reason': 'many'}
                          for e in excluded[EXCLUSIONS_MAX:])
        excluded = excluded[:EXCLUSIONS_MAX]
    tls_front = any(s['tls'] for s in usable)
    tls_back = any(s['parsed']['tls'] for s in usable)
    redirect = tls_front and bool(conf['http_port'])
    http_used = bool(conf['http_port']) and (redirect or any(not s['tls'] for s in usable))
    needed = list(ALWAYS) + (list(TLS) if tls_front or tls_back else []) + (list(REDIRECT) if redirect else [])
    found, missing = modules(needed)
    the_mpm = mpm()
    if missing or the_mpm is None:
        raise Refused('module', ', '.join(missing + ([] if the_mpm else ['an MPM'])))
    ports = ([(conf['http_port'], 'http')] if http_used else []) + \
        ([(conf['https_port'], 'https')] if tls_front else [])
    where = listen_found if listen_found is not None else addresses(conf, run)
    return {'modules': found, 'mpm': the_mpm, 'usable': usable, 'skipped': skipped, 'crs': crs, 'ports': ports,
            'where': where, 'tls_front': tls_front, 'http_used': http_used, 'exclusions': excluded,
            'ex_skipped': ex_skipped}


def context(facts, sites):
    """The templates' context."""
    default_cert = None
    if facts['tls_front']:
        first = next(s for s in sites if s['https'])
        default_cert = {'crt': first['crt'], 'key': first['key']}
    ports = facts['ports']
    return {
        'modules': facts['modules'], 'mpm': facts['mpm'], 'security2': security2(),
        'listen': listen_lines(facts['where'], ports),
        'http_port': next((p for p, proto in ports if proto == 'http'), None),
        'https_port': next((p for p, proto in ports if proto == 'https'), None),
        'default_cert': default_cert, 'sites': sites, 'exclusions': exclusion_context(facts['exclusions']),
        'crs': crs_folder(), 'etc': common.ETC,
        'run': common.RUN, 'logs': common.LOGS, 'work': common.WORK, 'pidfile': common.PIDFILE,
        'rotatelogs': common.ROTATELOGS, 'trust': common.TRUST,
    }


def configuration(facts, conf, certs, folder=None):
    """(the context, {path: text}) of the two files Apply writes; in folder where one is given (trial())."""
    ctx = context(facts, site_context(facts['usable'], conf, certs))
    folder = ctx['etc'] = folder or ctx['etc']
    return ctx, {folder + '/httpd.conf': render('httpd.conf', ctx),
                 folder + '/modsecurity.conf': render('modsecurity.conf', ctx)}


def certificate_files(root, usable, folder):
    """Each certificate a site uses, as Apache is given it: ({refid: {crt, key}}, {path: (text, mode)}) -
    <refid>.crt, it and its chain (0644), and <refid>.key (0600), in a directory only root reads (folders()).
    Refused('certificate') for one System: Trust does not give with its key. Written with the two files
    (put()), and put back with them; what else is there is taken away only once Apache runs the new
    configuration (tidy_certificates): the one it runs may still name it."""
    certs, files = {}, {}
    for site in usable:
        refid = site['certificate']
        if not site['tls'] or refid in certs:
            continue
        found = common.certificate(root, refid)
        if found is None:
            raise Refused('certificate', refid)
        where = cert_paths(folder, refid)
        files[where['crt']] = (found['crt'], 0o644)
        files[where['key']] = (found['key'], 0o600)
        certs[refid] = where
    return certs, files


def tidy_certificates(folder, certs):
    keep = {os.path.basename(p) for item in certs.values() for p in item.values()}
    try:
        names = os.listdir(folder)
    except OSError:
        return
    for name in names:
        if name not in keep:
            try:
                os.unlink(os.path.join(folder, name))
            except OSError:
                pass


def httpd_test(conf_path, run=subprocess.run):
    """Apache's own test of a configuration: (passed, what it said)."""
    try:
        done = run([common.HTTPD, '-t', '-f', conf_path], capture_output=True, text=True, timeout=120,
                   check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return False, str(error)
    said = ' '.join(((done.stderr or '') + ' ' + (done.stdout or '')).split())
    if done.returncode < 0:
        said = ('httpd was ended by signal %d %s' % (-done.returncode, said)).strip()
    return done.returncode == 0, said[:600]


def trial(config=None, run=subprocess.run, listen_found=None):
    """Whether an Apply would start Apache now, for the self-check: '' where Apache takes what the Apply would
    write, and where a setting stops the Apply before Apache is asked (the page says which); else why not, in
    Apache's words or by what the packages no longer have. All of it is written to a directory only root reads
    and taken away again: the files of the last Apply, and the Apache that runs, stay as they are."""
    root = common.read_root(config)
    conf = common.general(root)
    os.makedirs(common.ETC, exist_ok=True)
    folder = tempfile.mkdtemp(prefix='trial.', dir=common.ETC)
    try:
        facts = plan(root, conf, common.sites(root), listen_found, run)
        certs, files = certificate_files(root, facts['usable'], folder + '/certs')
        files.update(configuration(facts, conf, certs, folder)[1])
        put(files)
        passed, said = httpd_test(folder + '/httpd.conf', run)
        return '' if passed else said.replace(folder, common.ETC) or 'no reason given'
    except Refused as refused:
        return {'packages': "httpd, rotatelogs or ModSecurity's module is not where the packages lay them down",
                'module': '%s (%s)' % (MESSAGES['module'], refused.detail)}.get(refused.code, '')
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def ours(pid):
    """Whether pid is the plugin's Apache: alive, and httpd with this configuration."""
    if not pid or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    try:
        args = subprocess.run(['ps', '-ww', '-o', 'args=', '-p', str(pid)], capture_output=True, text=True,
                              timeout=10, check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    return 'httpd' in args and common.ETC + '/httpd.conf' in args


def running_pid():
    """The pid of the plugin's Apache, from its pid file, when it is alive and is that Apache."""
    try:
        with open(common.PIDFILE, encoding='ascii') as handle:
            pid = int(handle.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None
    return pid if ours(pid) else None


def rc(action, run=subprocess.run):
    """The plugin's rc script, with the "one" prefix: config.xml decides whether Apache runs, not rc.conf.
    (Its exit code - None where it did not end within its minute, and what it began may go on - what it said.)"""
    try:
        done = run([common.RC, 'one' + action], capture_output=True, text=True, timeout=60, check=False)
        return done.returncode, ' '.join(((done.stdout or '') + ' ' + (done.stderr or '')).split())[:600]
    except subprocess.TimeoutExpired as error:
        return None, str(error)
    except OSError as error:
        return 1, str(error)


def error_log(day=None):
    """Apache's error log of a day (rotatelogs -l: local time, as datetime's)."""
    return os.path.join(common.LOGS, 'error_%s.log' % (day or datetime.date.today()).strftime('%Y%m%d'))


def log_mark():
    """Where Apache's error log ends now: what it writes after, log_since() reads."""
    path = error_log()
    try:
        return path, os.path.getsize(path)
    except OSError:
        return path, 0


def log_since(mark, limit=1 << 16):
    """What Apache itself wrote in its error log since the mark, its first 64 KiB - across midnight too, when the
    day's file changed. The lines of requests are left out: ModSecurity writes one for each rule that matched, with
    the path and the text the client sent, which could read as Apache's own word that it runs again or why it does
    not - and a site under a scan has more of them in a second than are read here."""
    path, size = mark
    parts = [(path, size)] + ([(error_log(), 0)] if error_log() != path else [])
    out = b''
    for name, start in parts:
        try:
            with open(name, 'rb') as handle:
                handle.seek(start)
                for line in handle:
                    if len(out) >= limit:
                        break
                    if not REQUEST.search(line):
                        out += line
        except OSError:
            pass
    return out.decode('utf-8', 'replace')


def said_since(mark, limit=3):
    """The lines of Apache's error log since the mark that say why it would not run."""
    lines = [line.strip() for line in log_since(mark).splitlines() if line.strip()]
    return ' '.join([line for line in lines if FATAL.search(line)][-limit:])[:600]


def wait_started(mark, started, sleep=time.sleep):
    """After a start: the pid as soon as Apache is there (it writes its pid file once it has bound); None when
    the start command failed, when Apache's log since the mark says it is ending, or after START_WAIT."""
    waited = 0.0
    while True:
        pid = running_pid()
        if pid:
            return pid
        if not started or waited >= START_WAIT or ENDING.search(log_since(mark)):
            return None
        sleep(STEP)
        waited += STEP


def wait_reloaded(pid, mark, sleep=time.sleep):
    """After a graceful restart of pid: pid as soon as its log since the mark says it runs the configuration
    again ("resuming normal operations"); None as soon as it is gone; at RELOAD_WAIT with neither, pid -
    still there, its restart said done by nothing."""
    waited = 0.0
    while True:
        if not ours(pid):
            return None
        if RESUMED.search(log_since(mark)):
            return pid
        if waited >= RELOAD_WAIT:
            return pid
        sleep(STEP)
        waited += STEP


def wait_gone(run=subprocess.run, sleep=time.sleep):
    """Until no process runs this configuration any more - the children a parent that ended leaves finish
    their requests and go - or GONE_WAIT passed."""
    waited = 0.0
    while waited < GONE_WAIT:
        try:
            left = run(['pgrep', '-f', 'httpd -f ' + common.ETC + '/httpd.conf'], capture_output=True, text=True,
                       timeout=10, check=False).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return
        if not left:
            return
        sleep(STEP)
        waited += STEP


def take(previous, run=subprocess.run, sleep=time.sleep):
    """Apache given the files just written - reloaded where it runs, else started - and the files before
    (previous, from put()) put back where it does not run them: (how it ended, what Apache said).
    'reloaded', 'started' - after a reload it did not survive too, where the start with the files before
    failed: an update of Apache's packages moved a module they name, and httpd -t took the new ones as the
    packages are now; or where the files before could not be written back, the disk being full, so that the
    new ones are what there is to start with; 'restored': it did not survive the reload, and the files before,
    put back, run again - or the rc script refused the reload and told Apache nothing, which never left them;
    'stopped': it did not survive the reload, and neither the files before nor the new ones started, the files
    before in place where there was room for them - the new ones not tried where the start with the files before
    is not known to have ended, whose late pid would be taken for theirs, or where one of them could not be put
    in place again, and never twice;
    'notstarted': it did not start, the files before are put back and Apache is stopped, as it was - an
    older configuration Apache was not running is never started in its place: it would publish what was
    stopped since, sites taken away or the plugin turned off."""
    pid = running_pid()
    mark = log_mark()
    if pid:
        code, out = rc('reload', run)
        if wait_reloaded(pid, mark, sleep):
            if code != 0 and not RESUMED.search(log_since(mark)):
                put_back(previous)
                return 'restored', out
            return 'reloaded', ''
        said = said_since(mark) or out
        new = put_back(previous)
        taken = False
        if not stands(previous):
            # not all of them written back: the new ones made whole again, never some of each - and httpd.conf,
            # which names the sites, says which of the two Apache is started with (a renewal's files: all of them)
            put_back(new)
            conf = paths()['conf']
            taken = stands({conf: new[conf]} if conf in new else new)
        wait_gone(run, sleep)
        mark = log_mark()
        code, out = rc('start', run)
        if wait_started(mark, code == 0, sleep):
            return ('started', '') if taken else ('restored', said)
        said = '%s; %s' % (said, said_since(mark) or out)
        ended = code or ENDING.search(log_since(mark))
        rc('stop', run)
        if not taken and ended and len(new) == len(previous):
            put_back(new)
            if stands(new):
                mark = log_mark()
                code, out = rc('start', run)
                if wait_started(mark, code == 0, sleep):
                    return 'started', ''
                said = '%s; %s' % (said, said_since(mark) or out)
                rc('stop', run)
            put_back(previous)
        return 'stopped', said
    code, out = rc('start', run)
    if wait_started(mark, code == 0, sleep):
        return 'started', ''
    said = said_since(mark) or out
    rc('stop', run)
    put_back(previous)
    return 'notstarted', said


def standing(path):
    """What a file is now, for put_back(): (its bytes, its mode), or None where there is none."""
    if not os.path.isfile(path):
        return None
    with open(path, 'rb') as handle:
        return handle.read(), stat.S_IMODE(os.stat(path).st_mode)


def put(files):
    """The files written - {path: text} at 0644, or {path: (text, mode)} - and what each was before, to be
    put back: {path: (bytes, mode) or None}. Where one cannot be written, those written are put back first."""
    previous = {}
    try:
        for path, item in files.items():
            data, mode = item if isinstance(item, tuple) else (item, 0o644)
            previous[path] = standing(path)
            common.write_file(path, data, mode)
    except OSError:
        put_back(previous)
        raise
    return previous


def put_back(previous):
    """The files as they were before: what stood in their place, to be put back in turn - without one that
    could not be read."""
    stood = {}
    for path, item in previous.items():
        try:
            stood[path] = standing(path)
        except OSError:
            pass
        try:
            if item is None:
                if os.path.lexists(path):
                    os.unlink(path)
            else:
                common.write_file(path, item[0], item[1])
        except OSError:
            pass
    return stood


def stands(files):
    """Whether every file is what put_back() was given for it."""
    try:
        return all(standing(path) == item for path, item in files.items())
    except OSError:
        return False


def folders():
    """Apache's own directories: the certificates' (root's alone), its runtime one (0755: its children open
    its locks there too), the logs' (root's alone) and ModSecurity's work files' (www's: Apache's children
    write them)."""
    for folder, mode in ((common.ETC, 0o755), (paths()['certs'], 0o700), (common.RUN, 0o755), (common.LOGS, 0o750),
                         (common.WORK, 0o750), (common.WORK + '/tmp', 0o750), (common.WORK + '/data', 0o750)):
        os.makedirs(folder, exist_ok=True)
        os.chmod(folder, mode)
    for folder in (common.WORK, common.WORK + '/tmp', common.WORK + '/data'):
        try:
            shutil.chown(folder, 'www', 'www')
        except (LookupError, OSError):
            pass


def keep(result):
    result['at'] = int(time.time())
    try:
        os.makedirs(common.STATE, exist_ok=True)
        common.write_json(paths()['apply'], result)
    except OSError:
        pass
    return result


def locked(lock, sleep=time.sleep):
    """The lock of an Apply, a renewal and an install of the Core Rule Set (crs.py) taken as soon as it is free;
    False where another held it for LOCK_WAIT."""
    waited = 0.0
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            if waited >= LOCK_WAIT:
                return False
        sleep(STEP)
        waited += STEP


def apply(config=None, run=subprocess.run, sleep=time.sleep, listen_found=None):
    """The page's Apply, the boot's and a new address's: its answer, kept for the page."""
    p = paths()
    os.makedirs(common.STATE, exist_ok=True)
    with open(p['lock'], 'w', encoding='utf-8') as lock:
        if not locked(lock, sleep):
            return {'status': 'failed', 'code': 'busy', 'detail': '',
                    'message': 'another Apply or a Core Rule Set install is running'}
        return applied(config, run, sleep, listen_found)


def applied(config=None, run=subprocess.run, sleep=time.sleep, listen_found=None):
    """An Apply under the lock its caller holds (apply(), crs.py's install), kept for the page. Where it
    leaves Apache running what it ran, the addresses said are those that run: the last Apply's."""
    before = common.read_json(paths()['apply'])
    result = _apply(config, run, sleep, listen_found)
    if result.get('status') == 'failed' and result.get('state') != 'stopped' and result.get('code') != 'busy':
        result['listen'] = before.get('listen', []) if isinstance(before.get('listen'), list) else []
    return keep(result)


def _apply(config, run, sleep, listen_found):
    p = paths()
    try:
        root = common.read_root(config)
    except (OSError, ValueError) as error:
        return {'status': 'failed', 'code': 'config.xml', 'detail': str(error),
                'message': 'config.xml could not be read; Apache was left as it was'}
    conf = common.general(root)
    prune(root)
    if not conf['enabled']:
        rc('stop', run)
        return {'status': 'ok', 'state': 'off', 'code': '', 'detail': '', 'message': 'off: Apache stopped',
                'sites': 0, 'skipped': [], 'listen': []}
    try:
        facts = plan(root, conf, common.sites(root), listen_found, run)
        certs, cert_files = certificate_files(root, facts['usable'], p['certs'])
        ctx, files = configuration(facts, conf, certs)
    except Refused as refused:
        result = {'status': 'failed', 'code': refused.code, 'detail': refused.detail, 'listen': [],
                  'skipped': refused.more.get('skipped', []), 'sites': 0}
        if refused.more.get('conflicts'):
            result['conflicts'] = refused.more['conflicts']
        if refused.code == 'nosite':
            # nothing to publish: Apache stopped, the settings as they are
            rc('stop', run)
            result.update({'status': 'ok', 'state': 'nosite', 'message': 'no site to publish: Apache stopped'})
            return result
        result['message'] = MESSAGES.get(refused.code, refused.code) + \
            (' (%s)' % refused.detail if refused.detail else '') + '; Apache was left as it was'
        return result
    except OSError as error:
        return {'status': 'failed', 'code': 'write', 'detail': str(error), 'sites': 0, 'skipped': [],
                'message': 'the configuration could not be written (%s); Apache was left as it was' % error}

    try:
        folders()
        previous = put(dict(cert_files, **files))
    except OSError as error:
        return {'status': 'failed', 'code': 'write', 'detail': str(error), 'sites': 0, 'skipped': [],
                'message': 'the configuration could not be written (%s); Apache was left as it was' % error}
    passed, said = httpd_test(p['conf'], run)
    base = {'sites': len(facts['usable']), 'skipped': facts['skipped'], 'crs': facts['crs'].get('version'),
            'listen': [x['text'] for x in ctx['listen']], 'exclusions': len(facts['exclusions']),
            'ex_skipped': facts['ex_skipped']}
    if not passed:
        put_back(previous)
        return dict(base, status='failed', code='config', detail=said, message='Apache refused the '
                    'configuration (%s); the one before is kept, and Apache was left as it was' % said)
    count = '%d site%s' % (len(facts['usable']), '' if len(facts['usable']) == 1 else 's')
    ended, said = take(previous, run, sleep)
    if ended in ('reloaded', 'started'):
        tidy_certificates(p['certs'], certs)
        return dict(base, status='ok', state='running', code='', detail='',
                    message='Apache %s with %s' % (ended, count))
    if ended == 'restored':
        return dict(base, status='failed', state='running', code='restored', detail=said,
                    message='Apache could not run the new configuration (%s); the one before runs again' % said)
    if ended == 'stopped':
        return dict(base, status='failed', state='stopped', code='start', detail=said, listen=[],
                    message='Apache stopped after the reload, and the configuration before did not start '
                    'again: ' + said)
    return dict(base, status='failed', state='stopped', code='start', detail=said, listen=[],
                message='Apache did not start (%s); the configuration before is kept, and Apache is stopped, '
                'as it was' % said)


def read_text(path):
    try:
        with open(path, encoding='utf-8') as handle:
            return handle.read()
    except (OSError, ValueError):
        return None


def renewed(config=None, run=subprocess.run, sleep=time.sleep):
    """The certificates Apache serves, as System: Trust has them now - each day, by cron.d (setup.py daily).
    OPNsense calls no plugin when a certificate changes, and os-acme-client renews its certificates in place:
    each one the running configuration names (certs/<refid>.crt) whose text or key System: Trust now gives
    otherwise is written again under its name, and Apache reloaded gracefully to take it, as an Apply would:
    once `httpd -t` takes the configuration with it. Where it does not - an update of Apache's packages since the
    last Apply - the certificates before are put back and Apache goes on with what it has loaded: a reload would end
    it. Nor is any written while a file of those packages is away: `httpd -t` does not start the program the
    logs go through, and a reload without it ends Apache too. Nothing else of the configuration is written, so
    a setting saved and not applied still waits for Apply. Where Apache does not survive the reload, the
    certificates before are put back and Apache started with them again, or with the renewed ones where it does
    not start with those (take()). Its answer {'status', 'renewed': [refid, ...]} joins the last Apply's when
    it did anything: a failure takes the place of the Apply's own words, which the next renewal that succeeds
    puts back. Nothing is done while the plugin is off or Apache is not running: its next start is an Apply,
    which exports them all."""
    p = paths()
    os.makedirs(common.STATE, exist_ok=True)
    with open(p['lock'], 'w', encoding='utf-8') as lock:
        if not locked(lock, sleep):
            return {'status': 'failed', 'code': 'busy', 'renewed': []}
        try:
            root = common.read_root(config)
        except (OSError, ValueError) as error:
            return {'status': 'failed', 'code': 'config.xml', 'detail': str(error), 'renewed': []}
        if not common.general(root)['enabled'] or not running_pid():
            return {'status': 'ok', 'renewed': []}
        try:
            exported = sorted(name[:-4] for name in os.listdir(p['certs']) if name.endswith('.crt'))
        except OSError:
            exported = []
        files, names = {}, []
        for refid in exported:
            found = common.certificate(root, refid)
            if found is None:
                continue                    # gone from System: Trust: the next Apply leaves its site out
            where = cert_paths(p['certs'], refid)
            if read_text(where['crt']) != found['crt'] or read_text(where['key']) != found['key']:
                files[where['crt']] = (found['crt'], 0o644)
                files[where['key']] = (found['key'], 0o600)
                names.append(refid)
        if not files:
            return {'status': 'ok', 'renewed': []}
        record = common.read_json(p['apply'])
        previous = None
        try:
            if packaged():
                previous = put(files)
        except OSError as error:
            result = {'status': 'failed', 'code': 'write', 'detail': str(error), 'renewed': [],
                      'message': 'a renewed certificate could not be written (%s); Apache was left as it was' % error}
        else:
            passed, said = httpd_test(p['conf'], run) if previous is not None else (False, '')
            if passed:
                ended, said = take(previous, run, sleep)
            elif previous is not None:
                put_back(previous)
                ended = 'refused'
            else:
                ended = 'packages'
            if ended == 'packages':
                result = {'status': 'failed', 'state': 'running', 'code': 'packages', 'detail': '', 'renewed': [],
                          'message': MESSAGES['packages'] + '; Apache was left as it was, with the certificates before'}
            elif ended == 'refused':
                result = {'status': 'failed', 'state': 'running', 'code': 'config', 'detail': said, 'renewed': [],
                          'message': 'Apache refused the configuration with the renewed certificates (%s); the ones '
                          'before are kept, and Apache was left as it was' % said}
            elif ended in ('reloaded', 'started'):
                result = {'status': 'ok', 'renewed': names,
                          'message': 'Apache reloaded with the certificates renewed in System: Trust'}
                if isinstance(record.get('applied'), dict):
                    for k in ANSWER:
                        record.pop(k, None)
                    record.update(record.pop('applied'))
                record.update({'renewed': names, 'renewed_at': int(time.time())})
            elif ended == 'restored':
                result = {'status': 'failed', 'state': 'running', 'code': 'restored', 'detail': said, 'renewed': [],
                          'message': 'Apache could not run the renewed certificates (%s); the ones before run '
                          'again' % said}
            else:
                result = {'status': 'failed', 'state': 'stopped', 'code': 'start', 'detail': said, 'renewed': [],
                          'listen': [], 'message': 'Apache did not run with the renewed certificates: ' + said}
        if result['status'] == 'failed':
            record.setdefault('applied', {k: record[k] for k in ANSWER if k in record})
            record.update({k: result.get(k, '') for k in ('status', 'state', 'code', 'detail', 'message')})
            record['listen'] = result.get('listen', record.get('listen', []))
            record['at'] = int(time.time())
        try:
            common.write_json(p['apply'], record)
        except OSError:
            pass
        return result


def preserve(root):
    """The days OPNsense keeps its own logs (System: Settings: Logging, Preserve logs), 31 by default."""
    value = common.text(root.find('OPNsense/Syslog/general') if root is not None else None, 'maxpreserve')
    return int(value) if re.fullmatch(r'[0-9]{1,4}', value) and int(value) > 0 else KEEP_DAYS


def logs_cap():
    """The most the logs' day files may hold together: LOGS_MAX, or a LOGS_SHARE-th of their file system."""
    try:
        found = os.statvfs(common.LOGS)
        return min(LOGS_MAX, found.f_blocks * found.f_frsize // LOGS_SHARE)
    except (OSError, AttributeError):
        return LOGS_MAX


def prune(root=None, today=None, cap=None):
    """The audit and error logs' day files older than preserve() days taken away - none for its age where
    config.xml could not be read (root None): how many days its owner keeps is not known then - and then, while
    those left hold more than logs_cap() (or cap), the oldest days' - never today's: [their names]."""
    day = today or datetime.date.today()
    oldest = (day - datetime.timedelta(days=preserve(root))).strftime('%Y%m%d') if root is not None else ''
    gone, kept = [], []
    try:
        names = sorted(os.listdir(common.LOGS))
    except OSError:
        return gone
    for name in names:
        found = LOG_DAY.match(name)
        if not found:
            continue
        path = os.path.join(common.LOGS, name)
        if found.group(2) < oldest:
            try:
                os.unlink(path)
                gone.append(name)
            except OSError:
                pass
            continue
        try:
            kept.append((found.group(2), name, os.path.getsize(path)))
        except OSError:
            pass
    limit = logs_cap() if cap is None else cap
    total = sum(size for _, _, size in kept)
    for date, name, size in sorted(kept):
        if total <= limit or date >= day.strftime('%Y%m%d'):
            break
        try:
            os.unlink(os.path.join(common.LOGS, name))
            gone.append(name)
            total -= size
        except OSError:
            pass
    return gone


def main(argv):
    command = argv[1] if len(argv) > 1 else ''
    if command == 'apply':
        print(json.dumps(apply()))
        return 0
    if command == 'enabled':
        try:
            print(json.dumps({'enabled': common.general(common.read_root())['enabled'], 'read': True}))
        except (OSError, ValueError):
            print(json.dumps({'enabled': False, 'read': False}))
        return 0
    if command == 'render':
        try:
            root = common.read_root()
            conf = common.general(root)
            facts = plan(root, conf, common.sites(root))
            certs = certificate_files(root, facts['usable'], paths()['certs'])[0]
            files = configuration(facts, conf, certs)[1]
        except Refused as refused:
            print(json.dumps({'status': 'failed', 'code': refused.code, 'detail': refused.detail}))
            return 0
        except (OSError, ValueError) as error:
            print(json.dumps({'status': 'failed', 'code': 'config.xml', 'detail': str(error)}))
            return 0
        for path, data in files.items():
            sys.stdout.write('# ---- %s\n%s' % (path, data))
        return 0
    if command in ('prune', 'daily'):
        try:
            root = common.read_root()
        except (OSError, ValueError):
            root = None
        out = {'pruned': prune(root)}
        if command == 'daily':
            out['certificates'] = renewed()
        print(json.dumps(out))
        return 0
    print('usage: setup.py apply | render | prune | daily | enabled', file=sys.stderr)
    print('setup.py, from os-modsecurity (https://github.com/AbdelmonemAwad/os-modsecurity)', file=sys.stderr)
    return 0


if __name__ == '__main__':
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    sys.exit(main(sys.argv))
