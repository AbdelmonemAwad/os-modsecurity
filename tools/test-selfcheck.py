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
"""Web Application Firewall's own self-check (src/opnsense/scripts/modsecurity/selfcheck.py), which only warns,
with stand-ins and no FreeBSD; the common part is tools/test-selfcheck-core.py's.

  - httpd-config, setup.trial() stood in for (tools/test-setup.py runs it): an Apply that would start Apache now
    passes, one that would not fails with Apache's words; the plugin off: not asked;
  - httpd-written through a stand-in httpd: -t taking the configuration the last Apply wrote passes, refusing it is
    a warning with its words, and so is one that crashes or misses a library; one that does not end, is killed or is
    not started has given no answer; the plugin off or no configuration written: not looked at;
  - its part only warns; once its check passes again switch() makes an Apply where Apache does not run, and leaves a
    running one as it is; an Apply that a setting refused is not tried again;
  - rc.d/modsecurity asks no record of the self-check.

    python3 tools/test-selfcheck.py
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'modsecurity')
sys.path.insert(0, SCRIPTS)
import common                                                            # noqa: E402
import selfcheck                                                         # noqa: E402
import selfcheck_core as core                                            # noqa: E402
import setup                                                             # noqa: E402

FAILED = []
WORK = tempfile.mkdtemp(prefix='modsecurity-selfcheck-')


def ok(cond, what):
    print('%s %s' % ('ok  ' if cond else 'FAIL', what))
    if not cond:
        FAILED.append(what)


def tool(path, text):
    with open(path, 'w') as h:
        h.write('#!/bin/sh\n' + text)
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
    return path


enabled = {'on': True}
common.read_root = lambda path=None: object()
common.general = lambda root: {'enabled': enabled['on']}
common.ETC = os.path.join(WORK, 'etc')
os.makedirs(common.ETC)

# ---------------------------------------------------------------------- httpd-config: would an Apply start Apache
asked, answer = [], ['']
setup.trial = lambda run=None: asked.append(1) or answer[0]
ok(selfcheck.httpd_config() == '' and asked == [1], 'an Apply would start Apache now: passes')
answer[0] = "AH00526: Syntax error on line 12 of httpd.conf: Invalid command 'SecRuleEngine'"
ok(selfcheck.httpd_config() == 'an Apply would not start Apache now: ' + answer[0], 'it would not: fails, with what Apache says')
enabled['on'] = False
ok(selfcheck.httpd_config() == '' and len(asked) == 2 and selfcheck.in_use() == {'start': False},
   'the plugin off: not asked, not in use')
enabled['on'] = True

# ---------------------------------------------------------------------- httpd-written: a restart from the services
said = os.path.join(WORK, 'said')
open(said, 'w').close()
common.HTTPD = tool(os.path.join(WORK, 'httpd'), 'cat "%s" >&2\n[ "$1" = -t ] || exit 2\n[ -f "$3" ] || exit 3\n[ -s "%s" ] && exit 1\n'
                    'echo "Syntax OK" >&2\n' % (said, said))
ok(selfcheck.httpd_written() == '', 'no configuration written yet: nothing to say')
open(setup.paths()['conf'], 'w').write('ServerRoot "/usr/local"\n')
ok(selfcheck.httpd_written() == '', 'Apache taking the one the last Apply wrote: passes')
open(said, 'w').write('httpd: Syntax error on line 38: Cannot load /usr/local/lib/mod_security2.so into server\n')
ok('Cannot load' in selfcheck.httpd_written() and 'an Apply writes it anew' in selfcheck.httpd_written(),
   'Apache refusing it: said with its words, and what writes it anew')
httpd, real_run = common.HTTPD, core.run
common.HTTPD = tool(os.path.join(WORK, 'crashes'), 'kill -11 $$\n')
ok('httpd was ended by signal 11' in selfcheck.httpd_written(), 'an Apache that crashes would not start either: said')
common.HTTPD = tool(os.path.join(WORK, 'linker'), 'echo \'ld-elf.so.1: Shared object "libapr-1.so.0" not found, required by "httpd"\' >&2\nexit 1\n')
ok('libapr-1.so.0' in selfcheck.httpd_written(), 'nor one that misses a library of its own: said')
for what, text in (('that does not end', 'exec sleep 20\n'), ('that is killed', 'kill -9 $$\n')):
    common.HTTPD = tool(os.path.join(WORK, 'late'), text)
    core.run = lambda argv, timeout=60, **kw: real_run(argv, timeout=0.5)
    result = core.results_of('httpd-written', None, selfcheck.httpd_written)
    ok(result['ok'] is None, 'one %s has given no answer (%s)' % (what, result['reason']))
core.run = lambda argv, timeout=60, **kw: (_ for _ in ()).throw(OSError(12, 'Cannot allocate memory'))
ok(core.results_of('httpd-written', None, selfcheck.httpd_written)['ok'] is None, 'nor one not started for want of memory')
common.HTTPD, core.run = httpd, real_run
enabled['on'] = False
ok(selfcheck.httpd_written() == '', 'the plugin off: not looked at')
enabled['on'] = True
real_root, common.read_root = common.read_root, lambda path=None: (_ for _ in ()).throw(ValueError('config.xml does not parse'))
result = core.results_of('httpd-config', 'start', selfcheck.httpd_config)
common.read_root = real_root
ok(result['ok'] is None, 'a configuration that cannot be read: no answer (%s)' % result['reason'])
ok({cid: (part, error) for cid, part, _, error in core.CHECKS} == {'httpd-config': ('start', False), 'httpd-written': (None, False)},
   'the first is the part\'s, the second a warning of no part')
ok(core.warned() == ['start'], 'the part only warns: nothing is switched off')

# ---------------------------------------------------------------------- switch(): Apache started once its check passes
ran, said = [], ['{"status": "ok", "state": "running", "message": "Apache started with 1 site"}']
core.run = lambda argv, timeout=60, **kw: ran.append(argv) or subprocess.CompletedProcess(argv, 0, said[0], '')
APPLY = [core.PYTHON, os.path.join(SCRIPTS, 'setup.py'), 'apply']
pid = [4242]
setup.running_pid = lambda: pid[0]
selfcheck.switch('start', False)
ok(ran == [], 'its check passes again, Apache running all along: left as it is')
pid[0] = None
selfcheck.switch('start', False)
ok(ran == [APPLY], 'Apache not running since a boot: an Apply, as at boot')
enabled['on'] = False
selfcheck.switch('start', False)
ok(ran == [APPLY], 'the plugin turned off meanwhile: nothing started')
enabled['on'] = True
said[0], core.TRY_AGAIN = '{"status": "failed", "code": "start", "message": "Apache did not start (port 443)"}', 0
try:
    selfcheck.switch('start', False)
    ok(False, 'an Apply that failed is an error')
except RuntimeError as error:
    ok('Apache did not start' in str(error), 'an Apply that failed is an error with its reason')
# an Apply a setting refused, as setup.py says it, is no step left to do; one the packages or a missing address refused is
for code, wanted in ((c, c not in setup.SETTINGS) for c in setup.MESSAGES):
    said[0] = json.dumps({'status': 'failed', 'code': code, 'message': setup.MESSAGES[code] + '; Apache was left as it was'})
    try:
        selfcheck.switch('start', False)
        failed = ''
    except RuntimeError as error:
        failed = str(error)
    ok((setup.MESSAGES[code] in failed) == wanted and bool(failed) == wanted,
       'an Apply refused with "%s": %s' % (code, 'tried again by a later look' if wanted else 'left to the page, which names it'))
said[0] = 'Traceback (most recent call last):'
try:
    selfcheck.switch('start', False)
    ok(False, 'an answer that cannot be read is an error')
except RuntimeError as error:
    ok('no answer that can be read' in str(error), 'an answer that cannot be read is an error')
ok('safemode' not in open(os.path.join(ROOT, 'src', 'etc', 'rc.d', 'modsecurity'), encoding='utf-8').read(),
   'rc.d/modsecurity asks no record: Apache itself says whether it starts')

shutil.rmtree(WORK, ignore_errors=True)
print('%d failed' % len(FAILED) if FAILED else 'all passed')
sys.exit(1 if FAILED else 0)
