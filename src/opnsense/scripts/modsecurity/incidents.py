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
"""The Incidents tab's question, through configd as root: what the rules found, read from ModSecurity's audit
log (settled point 7a: JSON, one record a line, a file a day - modsecurity.conf). The log is root's, so the
web GUI reads none of it itself.

    incidents.py      {"rows": [...], "read": lines, "files": files, "more": bool}, newest first; exit 0

Each record is a transaction ModSecurity kept: one that matched a rule, or was refused, or that its site
answered with an error (SecAuditLogRelevantStatus). A row of it: when, its site - by the host name it asked
for, as Apache chose the site's virtual host - the client's address, the method and the path, the status
answered, what was done (blocked: ModSecurity refused it; detected: a rule matched and it passed, in
Detection only or below the anomaly threshold; logged: no rule matched, kept for its error status), its anomaly
score where the Core Rule Set gave one, and each rule that matched with its id, its message and its
severity - the Core Rule Set's evaluation and reports (949xxx, 959xxx, 980xxx) left out, as they are no
finding of their own, and so is a rule's execution error (PCRE's match limit reached on a long or binary
value): written in Apache's own log, a record kept for it alone is no row.

Nothing a request carried is passed on but its path: no query, no header, no body, and none of the text a
rule matched (a rule's data can quote a password or a session's cookie), only the name of the parameter,
cookie or header it was found in - which an exclusion made from the row takes.

At most ROWS rows, of at most READ_MAX bytes read from the newest day back: a busy site's older records are
said to be there ('more'), not read.
"""

import datetime
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

ROWS = 1000
READ_MAX = 64 << 20
LINE_MAX = 1 << 20
CHUNK = 1 << 16
DAY = re.compile(r'audit_([0-9]{8})\.log\Z')
MONTHS = {m: i for i, m in enumerate(('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov',
                                      'Dec'), start=1)}
# ModSecurity 2's time: 22/Nov/2026:10:11:12 +0000, with microseconds after the seconds in some builds.
TIME = re.compile(r'([0-9]{2})/([A-Z][a-z]{2})/([0-9]{4}):([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?\s*'
                  r'([+-][0-9]{4})?')
# A message's parts, as ModSecurity writes them: [id "942100"] [msg "..."] [severity "CRITICAL"] [data "..."]
PART = re.compile(r'\[(id|msg|severity|data) "((?:[^"\\]|\\.)*)"\]')
FOUND_IN = re.compile(r'found within (ARGS|REQUEST_COOKIES|REQUEST_HEADERS):([A-Za-z0-9_.\[\]-]{1,128}):')
SCORE = re.compile(r'(?:Total Score|blocking)[:=] ?\(?([0-9]{1,6})')
# ModSecurity's own refusal of a request body too large for its limit, with files or without.
LIMIT = re.compile(r'\ARequest body (?:\(Content-Length\) |no files data length )?is larger than the configured limit')
# A rule that could not run - PCRE's match limit reached on a long or binary value: ModSecurity 2.9 writes it as
# a message with the rule's id, no msg and no finding (2026-11-22, the second XGS 3300, a 2 MiB upload: shown as
# detected by 932250 and 932260).
ERROR = re.compile(r'\] - Execution error - ')
KINDS = {'ARGS': 'args', 'REQUEST_COOKIES': 'cookie', 'REQUEST_HEADERS': 'header'}
# The Core Rule Set's own evaluation and reports: the score's judgement, not a finding.
EVALUATION = ((949000, 949999), (959000, 959999), (980000, 980999))
TEXT_MAX = 300


def lines_back(path, budget):
    """The lines of a file from its end to its start, newest first, as far as budget bytes: (lines, read,
    whether its start was reached)."""
    out, read = [], 0
    try:
        with open(path, 'rb') as handle:
            handle.seek(0, os.SEEK_END)
            at = handle.tell()
            rest = b''
            while at > 0 and read < budget:
                step = min(CHUNK, at, budget - read)
                at -= step
                handle.seek(at)
                data = handle.read(step) + rest
                read += step
                parts = data.split(b'\n')
                rest = parts[0]
                for part in reversed(parts[1:]):
                    if part.strip():
                        out.append(part)
                if len(rest) > LINE_MAX:
                    rest = b''
            if at == 0 and rest.strip():
                out.append(rest)
            return out, read, at == 0
    except OSError:
        return out, read, True


def when(value):
    """A record's time as seconds since the epoch, or None."""
    found = TIME.search(str(value or ''))
    if not found or found.group(2) not in MONTHS:
        return None
    try:
        moment = datetime.datetime(int(found.group(3)), MONTHS[found.group(2)], int(found.group(1)),
                                   int(found.group(4)), int(found.group(5)), int(found.group(6)))
    except ValueError:
        return None
    zone = found.group(7) or '+0000'
    offset = (int(zone[1:3]) * 60 + int(zone[3:5])) * (1 if zone[0] == '+' else -1)
    moment = moment.replace(tzinfo=datetime.timezone(datetime.timedelta(minutes=offset)))
    return int(moment.timestamp())


def evaluation(rule):
    return any(low <= rule <= high for low, high in EVALUATION)


def unquote(text):
    return re.sub(r'\\(.)', r'\1', text)


def clip(text):
    text = ' '.join(str(text).split())
    return text if len(text) <= TEXT_MAX else text[:TEXT_MAX - 3] + '...'


def findings(messages):
    """(rules [{id, msg, severity}] each once, the targets they were found in {(kind, name)}, the anomaly
    score or None) of an audit record's messages. The targets are none where a finding said no target: an
    exclusion of one target would leave that finding - a content type, a method, a parameter's name - to
    refuse the request still."""
    rules, targets, score, seen, untargeted = [], set(), None, set(), False
    for message in messages:
        if not isinstance(message, str) or ERROR.search(message):
            continue
        parts = {}
        for name, value in PART.findall(message):
            parts.setdefault(name, unquote(value))
        if not re.fullmatch(r'[0-9]{1,7}', parts.get('id', '')):
            continue
        rule = int(parts['id'])
        if evaluation(rule):
            found = SCORE.search(parts.get('msg', '') + ' ' + parts.get('data', ''))
            if found and score is None:
                score = int(found.group(1))
            continue
        found = FOUND_IN.findall(parts.get('data', ''))
        untargeted = untargeted or not found
        for kind, name in found:
            targets.add((KINDS[kind], name))
        if rule not in seen:
            seen.add(rule)
            rules.append({'id': rule, 'msg': clip(parts.get('msg', '')), 'severity': parts.get('severity', '')})
    return rules, set() if untargeted else targets, score


def limit_refused(part):
    """Whether ModSecurity refused the request for its body's size: a site's limit or modsecurity.conf's, with
    SecRequestBodyLimitAction Reject. ModSecurity 2.9 answers it 413 and writes no action part for it, so it is
    known by its message and the 413 - in Detection only too, where ModSecurity 2.9.15 still refuses a form above
    the limit without files with 413 (2026-11-22, the XGS 136: such a 413 was shown as detected, or logged for its
    status). A file above the limit in Detection only is answered 500, an error of its own: logged for it."""
    messages = part['audit_data'].get('messages')
    return (part['response'].get('status') == 413 and isinstance(messages, list) and
            any(isinstance(m, str) and LIMIT.search(m) for m in messages))


def site_of(host, entries):
    """The site whose names take a host name, as Apache chose its virtual host among the sites it is given: a
    name exactly, else a wildcard's; None for a name no site has."""
    host = (host or '').strip().lower().rstrip('.')
    if host.startswith('['):
        host = host.split(']')[0] + ']'
    else:
        host = host.split(':')[0]
    for site in entries:
        if host in site['names']:
            return site
    for site in entries:
        if any(common.covers(name, host) for name in site['names'] if name.startswith('*.')):
            return site
    return None


def row(record, entries):
    """The Incidents tab's row of one audit record, or None where it is not one."""
    if not isinstance(record, dict):
        return None
    part = {k: (record.get(k) if isinstance(record.get(k), dict) else {}) for k in
            ('transaction', 'request', 'response', 'audit_data')}
    if not part['transaction'] and not part['request'].get('request_line'):
        return None
    headers = part['request'].get('headers') if isinstance(part['request'].get('headers'), dict) else {}
    host = next((str(v) for k, v in headers.items() if str(k).lower() == 'host'), '')
    line = str(part['request'].get('request_line') or '')
    pieces = line.split(' ')
    method = pieces[0] if len(pieces) > 1 and re.fullmatch(r'[A-Z]{1,20}', pieces[0]) else ''
    uri = pieces[1] if len(pieces) > 1 else ''
    path = uri.split('?')[0].split('#')[0]
    messages = part['audit_data'].get('messages')
    rules, targets, score = findings(messages if isinstance(messages, list) else [])
    action = part['audit_data'].get('action') if isinstance(part['audit_data'].get('action'), dict) else {}
    if action.get('intercepted') is True or limit_refused(part):
        done = 'blocked'
    elif rules:
        done = 'detected'
    else:
        done = 'logged'
    site = site_of(host, entries)
    status = part['response'].get('status')
    if done == 'logged' and not (isinstance(status, int) and status >= 400 and status != 404):
        # kept by the audit log for an engine's error alone - a rule that could not run - with no finding, no
        # refusal and no error answered: none of the tab's; Apache's own log has the error
        return None
    target = next(iter(targets)) if len(targets) == 1 else None
    first = re.fullmatch(r'[0-9]{1,3}', str(status if status is not None else ''))
    return {
        'id': clip(part['transaction'].get('transaction_id') or ''),
        'time': when(part['transaction'].get('time')),
        'site': site['uuid'] if site else '',
        'site_name': site['names'][0] if site and site['names'] else '',
        'host': clip(host.split(':')[0] if not host.startswith('[') else host),
        'client': clip(part['transaction'].get('remote_address') or ''),
        'method': method,
        # the path alone: a query can carry what the client typed - a password among it
        'path': clip(path),
        'status': int(first.group(0)) if first else None,
        'action': done,
        'score': score,
        'rules': rules,
        # the narrowest exclusion this row could have: the path, as the Exclusions tab takes one, and the one
        # target every finding was in
        'exclude_path': path if common.PATH.match(path) else '',
        'target_type': target[0] if target else '',
        'target': target[1] if target and common.TARGET.match(target[1]) else '',
    }


def incidents(root=None, limit=ROWS):
    try:
        root = root if root is not None else common.read_root()
        # the sites Apache is given: a site left out - under another's wildcard - never received a request
        entries = common.check_sites(common.general(root), common.sites(root), root)[0]
    except (OSError, ValueError):
        entries = []
    try:
        days = sorted((n for n in os.listdir(common.LOGS) if DAY.match(n)), reverse=True)
    except OSError:
        days = []
    rows, read, files, more = [], 0, 0, False
    for name in days:
        if len(rows) >= limit or read >= READ_MAX:
            more = True
            break
        files += 1
        found, used, whole = lines_back(os.path.join(common.LOGS, name), READ_MAX - read)
        read += used
        more = more or not whole
        for raw in found:
            if len(rows) >= limit:
                more = True
                break
            try:
                item = row(json.loads(raw.decode('utf-8', 'replace')), entries)
            except ValueError:
                continue
            if item is not None:
                rows.append(item)
    return {'rows': rows, 'read': read, 'files': files, 'more': more}


def main():
    try:
        print(json.dumps(incidents()))
    except Exception as error:  # the page always gets an answer it can read
        print(json.dumps({'rows': [], 'error': '%s: %s' % (type(error).__name__, error)}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
