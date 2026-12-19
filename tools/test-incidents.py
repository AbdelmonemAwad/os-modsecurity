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
"""incidents.py against audit logs written here as ModSecurity 2.9 writes them with SecAuditLogFormat JSON
(modsecurity.conf: parts A, B, F, H and Z, one record a line, a file a day), for the sites of
tools/fixtures/config.xml - every address a documentation one.

What is checked: each record a row - when, its site by the host name it asked for (a name, a wildcard's, none),
the client, the method and the path without its query, the status, what was done (blocked, detected, logged for
its status), the anomaly score, each rule that matched with its id, message and severity once, the Core Rule
Set's evaluation and reports left out; the one target every finding was in, for the narrowest exclusion, and
none where they differ; nothing a request carried but its path - no query, no header, none of what a rule
matched; the newest first, across the days; at most the rows asked for, and 'more' where there are others; a
line that is no record, a record that is no object, a part that is no object, all passed over; no log at all;
a day file read from its end only as far as the budget, and 'more' said.

    python3 tools/test-incidents.py"""
import json
import os
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, 'src/opnsense/scripts/modsecurity'))
import common  # noqa: E402
import incidents  # noqa: E402

failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


TOP = tempfile.mkdtemp(prefix='test-incidents.')
common.LOGS = TOP + '/log/modsecurity'
common.CONFIG = TOP + '/config.xml'
os.makedirs(common.LOGS)
with open(os.path.join(HERE, 'fixtures', 'config.xml'), encoding='utf-8') as handle:
    text = handle.read()
# The shop served over plain HTTP here: which site a record is of does not depend on its certificate, and
# tools/test-setup.py makes the certificates it needs.
with open(common.CONFIG, 'w', encoding='utf-8') as handle:
    handle.write(text.replace('<certificate>6a1b2c3d4e5f6</certificate>', '<certificate/>'))

SHOP = '0d0c3b6e-1a2b-4c3d-8e4f-0a1b2c3d4e01'
INTRANET = '0d0c3b6e-1a2b-4c3d-8e4f-0a1b2c3d4e02'


def message(rule, msg, severity='CRITICAL', data=''):
    """A rule's message as ModSecurity 2 writes it into part H."""
    return ('Warning. detected SQLi using libinjection. [file "/usr/local/etc/os-modsecurity/crs/4.25.2/rules/'
            'REQUEST-942-APPLICATION-ATTACK-SQLI.conf"] [line "46"] [id "%d"] [msg "%s"] [data "%s"] '
            '[severity "%s"] [ver "OWASP_CRS/4.25.2"] [tag "attack-sqli"] [hostname "203.0.113.1"] '
            '[uri "/search"] [unique_id "x"]' % (rule, msg.replace('"', '\\"'), data.replace('"', '\\"'), severity))


def record(when, uid, host, line, status, messages, intercepted=False, client='198.51.100.7'):
    """An audit record as ModSecurity 2.9 writes it in JSON."""
    out = {
        'transaction': {'time': when, 'transaction_id': uid, 'remote_address': client, 'remote_port': 50123,
                        'local_address': '203.0.113.1', 'local_port': 443},
        'request': {'request_line': line, 'headers': {'Host': host, 'User-Agent': 'curl/8', 'Cookie': '****',
                                                      'Authorization': '****'}},
        'response': {'protocol': 'HTTP/1.1', 'status': status, 'headers': {'Content-Type': 'text/html'}},
        'audit_data': {'messages': messages, 'handler': 'proxy-server', 'producer': ['ModSecurity for Apache/2.9.15',
                                                                                     'OWASP_CRS/4.25.2'],
                       'server': 'Apache', 'engine_mode': 'ENABLED' if intercepted else 'DETECTION_ONLY'},
    }
    if intercepted:
        out['audit_data']['action'] = {'intercepted': True, 'phase': 2, 'message': 'Access denied with code 403 (phase 2).'}
    return json.dumps(out)


def write(day, lines):
    with open(os.path.join(common.LOGS, 'audit_%s.log' % day), 'w', encoding='utf-8') as handle:
        handle.write(''.join(line + '\n' for line in lines))


secret = "1' OR '1'='1 password=hunter2"
write('20261120', [
    record('20/Nov/2026:10:00:00 +0000', 'old1', 'www.example.com', 'GET /old HTTP/1.1', 200, [
        message(941100, 'XSS Attack Detected via libinjection', data='Matched Data: XSS data found within ARGS:q: <script>')]),
])
write('20261121', [
    record('21/Nov/2026:09:00:00 +0000', 'blk1', 'www.example.com:443', 'GET /search?q=%s HTTP/1.1' % secret, 403, [
        message(942100, 'SQL Injection Attack Detected via libinjection', data='Matched Data: s&sos found within ARGS:q: ' + secret),
        message(942100, 'SQL Injection Attack Detected via libinjection', data='Matched Data: again found within ARGS:q: x'),
        message(949110, 'Inbound Anomaly Score Exceeded (Total Score: 10)', data=''),
        message(980170, 'Anomaly Scores: (Inbound Scores: blocking=10, detection=10)', data='')], intercepted=True),
    'not a record',
    '[1, 2]',
    json.dumps({'transaction': 'x', 'request': [], 'response': None, 'audit_data': 5}),
    record('21/Nov/2026:09:05:00.123456 +0100', 'det1', 'a.intranet.example.org', 'POST /api/v1 HTTP/1.1', 200, [
        message(932100, 'Remote Command Execution: Unix Command Injection', 'CRITICAL',
                'Matched Data: ;ls found within ARGS:cmd: ;ls'),
        message(942100, 'SQL Injection Attack Detected via libinjection', data='Matched Data: x found within REQUEST_COOKIES:sid: x'),
        message(949110, 'Inbound Anomaly Score Exceeded (Total Score: 10)')]),
    record('21/Nov/2026:09:06:00 +0000', 'err1', 'unknown.example.net', 'GET /a%20b/c.php HTTP/1.1', 503, []),
    record('21/Nov/2026:09:07:00 +0000', 'odd1', 'EXAMPLE.com.', 'GET /x"y HTTP/1.1', 403, [
        message(920420, 'Request content type is not allowed by policy', 'CRITICAL', 'Matched Data: |text/plain| found within '
                'TX:content_type: |text/plain|')], intercepted=True),
])

got = incidents.incidents()
rows = got['rows']
check('every record a row, newest first across the days; what is no record passed over', [r['id'] for r in rows],
      ['odd1', 'err1', 'det1', 'blk1', 'old1'])
check('both day files read, nothing more there', [got['files'], got['more']], [2, False])
blocked = rows[3]
check('a request ModSecurity refused: blocked, its site by the host name asked for, its port aside', [
    blocked['action'], blocked['site'], blocked['site_name'], blocked['host'], blocked['status'], blocked['client'],
    blocked['method']], ['blocked', SHOP, 'www.example.com', 'www.example.com', 403, '198.51.100.7', 'GET'])
check('its rules each once, the Core Rule Set\'s evaluation and reports left out, its score', [
    blocked['rules'], blocked['score']],
    [[{'id': 942100, 'msg': 'SQL Injection Attack Detected via libinjection', 'severity': 'CRITICAL'}], 10])
check('its path without the query, and the one target every finding was in', [blocked['path'], blocked['exclude_path'],
                                                                                blocked['target_type'], blocked['target']],
      ['/search', '/search', 'args', 'q'])
check('nothing of what the request carried but its path: no query, no header, none of what a rule matched',
      [secret in json.dumps(got), 'hunter2' in json.dumps(got), 'curl/8' in json.dumps(got), '****' in json.dumps(got),
       's&sos' in json.dumps(got)], [False, False, False, False, False])
detected = rows[2]
check('a rule matched and the request passed: detected, a site by its wildcard - not the site under it that Apache is '
      'not given - the time with its zone', [
    detected['action'], detected['site'], detected['time'], detected['method'], [r['id'] for r in detected['rules']]],
    ['detected', INTRANET, 1795248300, 'POST', [932100, 942100]])
check('findings in a parameter and a cookie: no one target to offer', [detected['target_type'], detected['target']], ['', ''])
check('a finding in a parameter and one with no target: no target to offer, its exclusion would not stop the other',
      incidents.findings([message(942100, 'SQL Injection Attack Detected via libinjection',
                                  data='Matched Data: x found within ARGS:id: x'),
                          message(920420, 'Request content type is not allowed by policy', 'CRITICAL',
                                  'Matched Data: |text/plain| found within TX:content_type: |text/plain|')])[1], set())
check('findings all in one parameter: that target', incidents.findings([
    message(942100, 'SQL Injection Attack Detected via libinjection', data='Matched Data: x found within ARGS:id: x'),
    message(932100, 'Remote Command Execution: Unix Command Injection', 'CRITICAL',
            'Matched Data: ;ls found within ARGS:id: ;ls')])[1], {('args', 'id')})
logged = rows[1]
check('no rule, kept for its status: logged, a host no site has, its path not one an exclusion takes', [
    logged['action'], logged['site'], logged['site_name'], logged['host'], logged['status'], logged['rules'],
    logged['score'], logged['path'], logged['exclude_path']],
    ['logged', '', '', 'unknown.example.net', 503, [], None, '/a%20b/c.php', '/a%20b/c.php'])
odd = rows[0]
check('a host name in capitals with a dot at its end: its site; a path with a quote: no path offered', [
    odd['site'], odd['path'], odd['exclude_path'], odd['target']], [SHOP, '/x"y', '', ''])
check('the time of a record as seconds since the epoch', rows[4]['time'], 1795168800)

check('at most the rows asked for, the others said to be there', [len(incidents.incidents(limit=2)['rows']),
                                                                   incidents.incidents(limit=2)['more']], [2, True])
saved = incidents.READ_MAX
incidents.READ_MAX = 100
got = incidents.incidents()
check('a day file read from its end only as far as the budget: the newest records, more said', [
    [r['id'] for r in got['rows']][:1], got['more']], [[], True])
incidents.READ_MAX = saved
too_large = 'Request body (Content-Length) is larger than the configured limit (1048576).'
no_files = 'Request body no files data length is larger than the configured limit (16384).'
check('a body too large for its limit, refused 413 with no action part as ModSecurity 2.9 writes it: blocked, with a '
      'rule\'s finding or none; in Detection only too, which ModSecurity 2.9.15 refuses the same; a 413 of the '
      'backend\'s own: logged', [
          incidents.row(json.loads(record('22/Nov/2026:04:46:16 +0000', 'b1', 'www.example.com', 'POST /b HTTP/1.1', 413,
                                          [no_files], True).replace('"action"', '"unused"')), [])['action'],
          incidents.row(json.loads(record('22/Nov/2026:04:46:16 +0000', 'b2', 'www.example.com', 'POST /b HTTP/1.1', 413,
                                          [message(920450, 'HTTP header is restricted by policy'), too_large],
                                          True).replace('"action"', '"unused"')), [])['action'],
          incidents.row(json.loads(record('22/Nov/2026:04:46:16 +0000', 'b3', 'www.example.com', 'POST /b HTTP/1.1', 413,
                                          [too_large])), [])['action'],
          incidents.row(json.loads(record('22/Nov/2026:04:46:16 +0000', 'b4', 'www.example.com', 'POST /b HTTP/1.1', 413,
                                          [], True).replace('"action"', '"unused"')), [])['action']],
      ['blocked', 'blocked', 'blocked', 'logged'])
pcre = ('Rule 20c75650f370 [id "932250"][file "/usr/local/etc/os-modsecurity/crs/4.25.2/rules/REQUEST-932-APPLICATION-'
        'ATTACK-RCE.conf"][line "525"] - Execution error - PCRE limits exceeded (-47): (null).')
check('a rule that could not run (the match limit of PCRE) is no finding: a record of it alone with 200 is no row; beside a '
      'finding, only the finding; with an error answered, logged', [
          incidents.row(json.loads(record('22/Nov/2026:04:51:34 +0000', 'p1', 'www.example.com', 'POST /b HTTP/1.1', 200,
                                          [pcre, pcre.replace('932250', '932260')])), []),
          [r['id'] for r in incidents.row(json.loads(record('22/Nov/2026:04:51:34 +0000', 'p2', 'www.example.com',
                                                            'POST /b HTTP/1.1', 200, [pcre, message(942100, 'SQLi')])),
                                          [])['rules']],
          incidents.row(json.loads(record('22/Nov/2026:04:51:34 +0000', 'p3', 'www.example.com', 'POST /b HTTP/1.1', 502,
                                          [pcre])), [])['action']],
      [None, [942100], 'logged'])
check('a time that is none: none', [incidents.when(''), incidents.when('32/Nov/2026:00:00:00 +0000'),
                                    incidents.when('01/Foo/2026:00:00:00')], [None, None, None])
shutil.rmtree(common.LOGS)
check('no log at all: no row', incidents.incidents()['rows'], [])
os.unlink(common.CONFIG)
os.makedirs(common.LOGS)
write('20261122', [record('22/Nov/2026:00:00:00 +0000', 'n1', 'www.example.com', 'GET / HTTP/1.1', 403, [], True)])
check('config.xml not read: the rows without their sites', [(r['id'], r['site']) for r in incidents.incidents()['rows']],
      [('n1', '')])

shutil.rmtree(TOP, ignore_errors=True)
print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
