#!/usr/local/bin/python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-modsecurity (https://github.com/AbdelmonemAwad/os-modsecurity). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
"""Web Application Firewall's self-check: what is its own. The common part - when it runs, the contract read on
this firewall, the record, the warning - is selfcheck_core.py, written here by os-xgs-npu's
tools/selfcheck/generate.py from selfcheck.json (os-xgs-npu's docs/selfcheck.md).

    selfcheck.py [--after boot|update|install|recheck] [--wait] [--status]

THE PART. "start": Apache's next start. Apache runs with what it loaded, so an update of the apache24 or
ap24-mod_security packages that leaves it refusing the configuration takes the sites down only once it is stopped,
as at the next reboot. An Apply does not start an Apache that would refuse what it writes (setup.py tests it first),
so nothing has to be held back, and the part only warns: before that reboot, in OPNsense's status and in the log. No
Apache is stopped here: the sites it publishes go on, with ModSecurity in front of them as it was loaded. Once a
check passes again, an Apply starts Apache where it does not run.

ITS CHECKS, beside the common ones:
  httpd-config   an Apply would start Apache now: what it would write, given to Apache's own test in a directory of
                 its own (setup.trial())
  httpd-written  so does the configuration the last Apply wrote, which a restart from OPNsense's services takes: a
                 warning, as an Apply writes it anew
An Apache that crashes, or that misses a library of its own, is what they look for: it would not start either. One
that does not end in time, is killed, or is not started for want of memory or room has given no answer.

Never fails its caller: prints one JSON object and exits 0 (selfcheck_core.main()).
"""
import json
import os
import signal
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selfcheck_core as core                                            # noqa: E402

common = core.own('common')
setup = core.own('setup')

HERE = os.path.dirname(os.path.abspath(__file__))


def asked(argv, timeout=60, **_options):
    """What setup.py's functions run Apache's test with here: no answer (core.Unlooked) where it did not end in time,
    was killed, or could not be started for want of something."""
    try:
        ran = core.run(argv, timeout=timeout)
    except Exception as e:
        core.answer(e)
        raise
    if -ran.returncode in (signal.SIGKILL, signal.SIGTERM):
        raise core.Unlooked('%s was ended by signal %d' % (os.path.basename(argv[0]), -ran.returncode))
    return ran


@core.check('httpd-config', 'start')
def httpd_config():
    said = in_use()['start'] and setup.trial(run=asked)
    return 'an Apply would not start Apache now: %s' % said[:300] if said else ''


@core.check('httpd-written', None)
def httpd_written():
    written = setup.paths()['conf']
    if not in_use()['start'] or not os.path.exists(written):
        return ''
    passed, said = setup.httpd_test(written, asked)
    return '' if passed else 'Apache refuses the configuration the last Apply wrote (%s): a restart from OPNsense\'s ' \
        'services would not start it, an Apply writes it anew' % said[:300]


def in_use():
    try:
        root = common.read_root()
    except (OSError, ValueError) as e:
        raise core.Unlooked('OPNsense\'s configuration cannot be read: %s' % e) from e
    return {'start': bool(root is not None and common.general(root).get('enabled'))}


def started(ran):
    """undone= for the Apply that starts Apache again: core.answered(), but where a setting refused it there is nothing
    left to do. The page names that setting, and OPNsense changed nothing there: the part would stay due, and the bell
    name it, until its owner corrects it."""
    try:
        code = json.loads(((ran.stdout or '').splitlines() or [''])[-1]).get('code')
    except (ValueError, AttributeError):
        code = None
    return '' if code in setup.SETTINGS else core.answered(ran)


def switch(part, now_off):
    """Its check passes again: an Apply where Apache does not run, as at boot - a boot since found it refusing the
    configuration, and nothing else would start it. The part only warns, so it is asked for nothing else."""
    if part == 'start' and not now_off and in_use()['start'] and not setup.running_pid():
        core.step([core.PYTHON, os.path.join(HERE, 'setup.py'), 'apply'], undone=started)


if __name__ == '__main__':
    sys.exit(core.main(sys.argv[1:], sys.modules[__name__]))
