<picture>
  <source media="(min-width: 641px) and (prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-modsecurity-dark.svg">
  <source media="(min-width: 641px) and (prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-modsecurity-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-modsecurity-narrow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-modsecurity-narrow-light.svg">
  <img src="https://npuforge.org/readme/top/os-modsecurity-light.svg" alt="os-modsecurity - OWASP Core Rule Set in front of published sites. os-xgs-npu turns two, December 2024 to December 2026. Thank you to everyone who tested, reported and contributed. Happy New Year 2027." width="100%">
</picture>

<p align="center">⚠️ <a href="https://npuforge.org/before-you-install/"><b>Before you install</b></a>: no warranty &middot; official source and licence</p>

<p align="center">
  <a href="https://github.com/AbdelmonemAwad/os-modsecurity/releases/latest"><img alt="the newest release" src="https://img.shields.io/github/v/release/AbdelmonemAwad/os-modsecurity?sort=semver&amp;style=flat-square&amp;label=release&amp;color=8250df"></a>
  <a href="https://github.com/AbdelmonemAwad/os-modsecurity/actions/workflows/checks.yml"><img alt="checks on main" src="https://img.shields.io/github/actions/workflow/status/AbdelmonemAwad/os-modsecurity/checks.yml?branch=main&amp;style=flat-square&amp;label=checks"></a>
  <a href="https://www.bestpractices.dev/projects/17974"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/17974/badge"></a>
  <a href="LICENSE"><img alt="licence: BSD-2-Clause" src="https://img.shields.io/badge/licence-BSD--2--Clause-blue.svg?style=flat-square"></a>
  <a href="#what-is-tested"><img alt="OPNsense 26.7" src="https://img.shields.io/badge/OPNsense-26.7-d94f00.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/opnsense-arabic"><img alt="the page in English and in Arabic" src="https://img.shields.io/badge/GUI-English%20%C2%B7%20Arabic-2da44e.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/os-xgs-npu"><img alt="part of os-xgs-npu" src="https://img.shields.io/badge/part%20of-os--xgs--npu-9a6700.svg?style=flat-square"></a>
</p>

# ModSecurity for OPNsense

A Web Application Firewall in front of the sites published through the firewall: each request received
on the firewall by an Apache of the plugin's own, inspected by ModSecurity with the OWASP Core Rule Set,
and passed to the site's backend.

**How to use its page**, tab by tab, with pictures and what each value means:
[the user guide](https://npuforge.org/docs/manual/web-application-firewall/), and
[the same in Arabic](https://npuforge.org/ar/manual/web-application-firewall/).

> **1.0.6, the latest (2027-01-02):** every column of the tables can be reached in a window of 1280 pixels,
> and *full help* opens again
> ([its notes](https://github.com/AbdelmonemAwad/os-modsecurity/releases/tag/v1.0.6)). 1.0.5 (2026-12-29):
> Apply says which configuration Apache runs, and is no longer misled by a request's text in Apache's log.
> 1.0.4 (2026-12-26)
> brought the self-check.
>
> **1.0.3 (2026-12-20):** every source file names where it comes from, and the scripts say so in
> their usage; nothing else changes since 1.0.2
> ([its notes](https://github.com/AbdelmonemAwad/os-modsecurity/releases/tag/v1.0.3)).
>
> **1.0.0, the first release (2026-11-20).** The first part is here: the sites, each one's mode and
> paranoia level, its certificate, and the Core Rule Set's install. Off by default. It ran on the second
> XGS 3300, the XGS 136 and a plain OPNsense on 2026-11-20, in plain HTTP, and with TLS on the second XGS
> 3300 and the XGS 136 on 2026-11-22: what was run is under [What is tested](#what-is-tested). Since 1.0.1
> (2026-11-20) its installer installs Apache and ModSecurity from OPNsense's repository where they are not
> there.
>
> **The second part, written (2026-11-22) and released in 1.0.2 (2026-11-30), run on the second XGS 3300 and
> the XGS 136 on 2026-11-22, on the second XGS 3300 again on 2026-11-29 and 2026-11-30, and on the XGS 136
> again on 2026-11-30:** the Incidents
> tab - what the rules found, from the audit log, each finding with its rule id - the Exclusions tab, each
> site's methods, content types and request body limits, and the Core Rule Set's line chosen and followed
> each day. Not run yet on a plain OPNsense.

<p align="center"><b>Contents:</b> <a href="#what-it-does">What it does</a> &middot; <a href="#engine-and-why-this-one">Engine, and why this one</a> &middot; <a href="#where-the-rules-come-from">Where the rules come from</a> &middot; <a href="#what-it-does-not-do">What it does not do</a> &middot; <a href="#not-yet-and-why">Not yet, and why</a> &middot; <a href="#what-is-tested">What is tested</a> &middot; <a href="#installation">Installation</a> &middot; <a href="#updates">Updates</a> &middot; <a href="#where-it-fits">Where it fits</a> &middot; <a href="#licence">Licence</a></p>

<p>
<a href="https://npuforge.org/docs/manual/web-application-firewall/"><picture>
  <source media="(min-width: 641px) and (prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/tour/os-modsecurity-dark.svg">
  <source media="(min-width: 641px) and (prefers-color-scheme: light)" srcset="https://npuforge.org/readme/tour/os-modsecurity-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/tour/os-modsecurity-narrow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://npuforge.org/readme/tour/os-modsecurity-narrow-light.svg">
  <img src="https://npuforge.org/readme/tour/os-modsecurity-light.svg" alt="XGS: Web Application Firewall in OPNsense on an XGS 3300, one tab after the other, and under each page what was measured: 403 for an injection into a database, a script in a field and a path that climbs out: each stopped by its rule; 1 field of one site let past one rule, with everything else still looked at; 0.44 s to show a thousand incidents, or the end of a day’s file of 100 MiB; 803 a second in Blocking at the first level with four connections; 542 at the fourth." width="100%">
</picture></a>
</p>

**Its page** on the second XGS 3300 with the lab's own traffic, one tab after the other, and under each what was
measured. What each part of it does, step by step:
[the user guide](https://npuforge.org/docs/manual/web-application-firewall/).

## What it does

**Services: Web Application Firewall** (XGS: Web Application Firewall, order 67, when os-xgs-npu is
installed), one page, off by default:

- **sites** - each with its host names (a wildcard as the whole first label, `*.example.com`), its backend
  (`http://` or `https://`, an address or a name, a port, a path), its certificate of System: Trust or
  none, its mode and its paranoia level. A host name belongs to one site: the page refuses a name another
  site has, or one under another site's wildcard, since Apache would give such a request to one of them by
  the order of its configuration, which the page does not show - at a site's Save, and when the grid's
  switch turns a site on (OPNsense's own switch saves without the model's checks, so the plugin checks
  first and says why in OPNsense's dialog). A request for a name no site has meets a
  catch-all that refuses it with 403, not inspected.
- **modes** - *Detection only*, every new site's first mode: each request is inspected and what the rules
  find is written to the audit log, and the request passes. *Blocking*: a request the Core Rule Set judges
  an attack, by its anomaly score, is refused with 403. ModSecurity's own `SecRuleEngine`, set in each
  site's virtual hosts. Two more things are refused: a request body larger than the site's limits - 12.5
  MiB with files and 128 KiB without unless the site has its own - with 413, before the Core Rule Set reads
  it (ModSecurity's recommended limits), in Detection only too: ModSecurity 2.9.15 refuses a form above the
  limit without files there with 413, and answers a file above the limit with 500, its body cut at the limit
  (the XGS 136, 2026-11-22; the second XGS 3300 had the same figures on 2026-11-20); and, in Blocking at every
  paranoia level, a method the site does not allow (rule 911100) or a request
  content type neither the Core Rule Set nor the site lists (920420). The site dialog says both.
- **what a site takes** - its **methods**, GET, HEAD, POST and OPTIONS by default, the Core Rule Set's own,
  and PUT, PATCH, DELETE and WebDAV's (PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK, REPORT) where its
  backend needs them; its **further content types**, added to the Core Rule Set's list (forms, multipart, XML,
  SOAP and JSON among them), never put in its place; and its own **request body limits**, with files in MiB
  (up to 1024) and without in KiB, the second no larger than the first. The methods and content types are set
  for the site's requests by its paranoia rule, before the Core Rule Set sets its own where none is (its rules
  901160 and 901162: `tx.allowed_methods`, `tx.allowed_request_content_type`), and only where they are not the
  Core Rule Set's own - a site that has none of its own is written as the first part wrote it; the limits in
  its virtual hosts (`SecRequestBodyLimit`, `SecRequestBodyNoFilesLimit`).
- **exclusions** - the Exclusions tab: rules of the Core Rule Set taken away from one site's requests where
  they refuse what the site needs, the Core Rule Set's own way of handling a false positive at run time (its
  documentation's rule exclusions): by rule ids or ranges of them, 50 at most; for every request of the site,
  or only those to a path given and under it (`/api/` every path in it, `/admin` itself and `/admin/...`, never
  `/administrator`); and either whole, or only for one parameter, cookie or
  header, which the rules then leave alone while they inspect the rest (`ctl:ruleRemoveById`,
  `ctl:ruleRemoveTargetById`; with a target, single ids, as ModSecurity takes a target off one rule at a time).
  Each is a rule of this plugin (ids 18001 to 18999) before the Core Rule Set's rules, matched by the site's
  host names as its paranoia rule is. Never taken away, refused at the save and at the grid's switch: the Core
  Rule Set's start (901xxx), its anomaly scores' evaluation (949xxx, 959xxx) and its reports (980xxx), any of
  which would turn a site's Blocking off whatever its findings, and this plugin's own rules (18000 to 19999). An
  enabled exclusion of a site disabled or not published, or one Apply cannot give Apache (a config.xml no Save
  checked), is left out and named under the cards. A site an exclusion names cannot be deleted until the exclusion is (OPNsense's
  own check of an item in use).
- **the Incidents tab** - what the rules found, newest first, read from the audit log through configd (it is
  root's): each request ModSecurity refused (*blocked*) - one with a body too large for its limit among them -
  each one a rule matched that passed - in Detection
  only, or below the anomaly score that blocks (*detected*) - and each one a site answered with an error
  (*logged for its status*); its time, its site by the host name it asked for (among the sites Apache is
  given, as Apache chose its virtual host), the client's address, the method and the path, the status, the
  anomaly score, and each rule that matched by its id - its message and severity beside it - the Core Rule
  Set's evaluation and reports left out, as they are no finding of their own, and so is a rule that could not
  run - PCRE's match limit reached on a long or binary value, as a 2 MiB upload reached it on the second XGS
  3300 - which Apache's own log says, a record kept for that alone not shown. The newest 1,000, of at most
  64 MiB read back from the newest day; searched and paged as OPNsense's own grids are. Only a request's path
  is shown - never its query, its headers or the text a rule matched in it, which can hold a password. A row's
  **Exclude** adds the narrowest exclusion it can - its site, its rules, its path, and the one parameter,
  cookie or header every finding was in where each said one - none where a finding names no target, as a
  content type or a method - not enabled, to be read and turned on in Exclusions, then applied.
- **paranoia levels** - 1 to 4, the Core Rule Set's own: level 1 for a new site, the fewest false
  positives; each level up runs more rules. Set for each site by a rule before the Core Rule Set's start
  (ids 19001 and on), by the host name its request names, which Apache chose the site by.
- **TLS** - a site with a certificate is served over HTTPS with it, and its plain HTTP requests are sent
  there; TLS 1.2 and 1.3 as Mozilla's intermediate profile has them. Without one, plain HTTP. A backend
  over HTTPS has its certificate checked, unless the site says not to: signed by an authority of the
  firewall's trust store, and valid for the site's host names - not for the name or address written in
  Backend. The host name the browser asked for is passed on (`ProxyPreserveHost`, for backends that serve
  several sites) and asked of the backend too (SNI), so the backend must present a certificate for the
  site's public name. A backend whose certificate names only itself needs the check turned off for its
  site; there is no switch yet to pass the backend's own name instead. A
  certificate renewed in System: Trust - os-acme-client renews them in place, and OPNsense tells no plugin -
  is served from the next Apply, or within a day without one: each day at 04:17 the certificates Apache
  serves are compared with System: Trust's, and one renewed is written again and - once Apache's own test
  takes the configuration with it - Apache reloaded gracefully with it, nothing else of its configuration
  changed, so a setting saved and not applied still waits for Apply. One Apache did not take is said on the
  page until a later one is taken, or until the next Apply. To take it at once, an ACME automation or
  System: Settings: Cron can run the configd action "Apply the Web Application Firewall's settings".
- **where Apache listens** - Settings' Listen interfaces' addresses, as OPNsense's web GUI takes its own
  (followed when one gets a new address), or every address; an HTTP port (80) and an HTTPS port (443). A
  port the web GUI holds where Apache would listen is refused, never taken, and the page says how to move
  the GUI: another TCP port, or its Listen interfaces, in System: Settings: Administration. The plugin
  never changes the GUI's settings.
- **the audit log** - JSON, one record a line, a file a day in `/var/log/modsecurity/audit_YYYYMMDD.log`:
  each transaction that matched a rule, or was refused or failed, with its rule ids - without the
  request's body or uploaded files, its `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie`
  headers masked where the record holds the request's and the response's headers (its parts B and F); a
  rule that matches one of their values writes the text it matched into its own message (part H), which
  nothing masks - whether ModSecurity 2.9.15 does there is not measured yet. Apache's
  own messages beside it (`error_YYYYMMDD.log`). Both kept as long as OPNsense keeps its own logs (System:
  Settings: Logging, 31 days by default), and under a total size - the smaller of 512 MiB and a quarter of
  the file system they are on, the oldest days going first, never today's: a day's own growth is not
  bounded. A night config.xml cannot be read, how many days are kept is not known, and none goes for its age.
  The Incidents tab reads it.
- **Apply** - writes Apache's configuration from the page's settings with the plugin's templates
  (`templates/OPNsense/ModSecurity`), has Apache test it (`httpd -t`), and only then starts or reloads Apache
  with it: a configuration Apache refuses is put back as it was, and Apache goes on with what it had.
  `httpd -t` does not bind a port or load a certificate, so the files before - the configuration and the
  certificates it names - are kept until Apache runs the new ones: a graceful restart Apache does not survive
  (a port another program holds) puts them back and starts Apache with them again, and the page says the one
  before runs again; where those do not start, as after an update of Apache's packages that moved a module
  they name, or cannot be put back, the disk being full, Apache is started with the new ones; where neither
  starts, and where Apache was not running and its start fails, the files before are in place, as far as there
  is room for them, and Apache is stopped. A reload is waited for until Apache's own log says it is done, 30
  seconds at most - in its own lines there, never in those of a request, which hold what a client sent. An
  Apply asked for while another one, or an install of the Core Rule Set, is under way waits for it to end, 30
  seconds at most: OPNsense tells of a new address once. A site that cannot be served - a certificate without
  its key, no port for its kind - is left out, named on the page with its reason.
- **System: Services** lists it while it is on; it starts at boot while it is on.

A backend receives each request with the host name the browser asked for, `X-Forwarded-Proto` (`http` or
`https`) and, from Apache's mod_proxy, `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Server`. The
client's address is the last entry of `X-Forwarded-For`: Apache appends it to any the client sent itself,
so a backend that trusts the first entry can be told any address.

Nothing here adds a firewall rule: a site reached from another network needs a rule on that interface
passing its port to This Firewall, which the page reminds of. A site published by a port forward instead
never meets the rules.

**On an XGS appliance** a fifth card says what the first lab measured: a site behind the firewall runs on the host
processor, never in hardware - a reverse proxy ends every connection on the firewall, which neither of
os-xgs-npu's flow makers offloads (a way out by `lo0`); on the second XGS 3300 (its coprocessor on vendor
version 22), 2,000 requests one at a time through Apache and the Core Rule Set at paranoia level 1 (plain
HTTP, Detection only): 148 a second, no flow in hardware, and about 75 a second for each host core, derived
from the processor time a request took - not a load test. On the XGS 136 the same across F1 was
not measured. The cost of each paranoia level, measured with the client on the firewall
itself on the second XGS 3300 on 2026-11-29 and on the XGS 136 on 2026-11-30, is under
[What is tested](#what-is-tested).

## Engine, and why this one

The first thought was libmodsecurity 3 with nginx's module, loaded into os-nginx's nginx. That
cannot be done on OPNsense 26.7.9 (read on the second XGS 3300, 2026-11-19): OPNsense's
repository has neither libmodsecurity 3 nor its nginx connector, its nginx is built with `MODSECURITY3=off`
(and NAXSI on), os-nginx's `nginx.conf` writes a fixed list of `load_module` lines with no place for
another, and a separate nginx would be the same package with the same module missing. What OPNsense's
repository does build is **Apache 2.4.70 with ModSecurity 2.9.15** - `apache24` and `ap24-mod_security`,
the pairing the Core Rule Set documents for Apache - so this plugin depends on those two packages
(`PLUGIN_DEPENDS`), as os-frontpanel depends on lcdproc - `install/install.sh` installs them from
OPNsense's repository when they are not there, since 1.0.1 - and runs Apache as its own instance: its
configuration in `/usr/local/etc/os-modsecurity`, its pid file `/var/run/modsecurity.pid`, never the
package's own configuration. Not taken: building libmodsecurity 3 and the connector here for each nginx
update OPNsense publishes (binaries to build, sign and keep up), and Coraza, which OPNsense has no package
for.

## Where the rules come from

The OWASP Core Rule Set publishes its releases on GitHub, each signed with its project's PGP key
(fingerprint `3600 6F0E 0BA1 6783 2158 8211 38EE ACA1 AB8A 6E72`). A firewall has no gpg (OPNsense installs
none), so the signature is to be checked before a release reaches one: the project's signing repository is to
fetch the release, check it with gpg against that fingerprint, and republish its minimal archive as a release
of this repository, `crs-<version>`, with `crs.json` (the archive's SHA-256 and size, the fingerprint it was
checked against) signed with the project's release key - the one chain of trust every plugin of the project
is installed by. It has no job for this yet, so no such release is published
([Not yet, and why](#not-yet-and-why)).

**Install**, in Settings, takes the newest such release of the line Settings follows - the
**4.25 line** by default, which receives the Core Rule Set's security fixes as backports with fewer changes
to its rules than the newest line, so fewer new false positives, or **the newest release of 4** - only when
`crs.json`'s Ed25519 signature verifies with a key in `release-keys/` and the archive is the one signed. It
never takes a release older than the one installed of the same line; choosing the 4.25 line again after the
newest one is the way back, and Install takes it then.

**Each day** (`cron.d`, 04:47), while the plugin is on, a Core Rule Set is installed and Settings' *Follow the
line by itself* is on - its default - the newest signed release of the line is
installed as Install installs it and applied; where Apache refuses the whole configuration with it, the version
before is made current again. A release not signed, or a list that cannot be read, changes nothing, and is
tried again the next day; a Core Rule Set of another line than the one followed is never changed by itself.
What the check last found is said in Settings, under the Core Rule Set. It asks GitHub for this repository's
list of releases once; the configd action "Update the OWASP Core Rule Set of the Web Application Firewall to
the newest signed release of its line" runs the same from System: Settings: Cron. The archive is unpacked into `/usr/local/etc/os-modsecurity/crs/<version>`
(its one top directory, files and directories only), its `crs-setup.conf.example` copied to `crs-setup.conf`
as the Core Rule Set's install says, tested by Apache, and only then used; the version before is kept until
the next install, and is made current again where Apply then finds Apache refusing the whole configuration
with the new one. Apache's configuration names the version's own directory, so a configuration put back
keeps the rules it ran with. A list of releases that cannot be read - a proxy's page in place of GitHub's -
is said as such, never as a line with no release.

By hand, an archive of the 4.25 line checked elsewhere with the Core Rule Set's own `gpg --verify` is taken
with the SHA-256 given, from a shell only - one of another line than Settings follows is refused, since
Install would take that line back: `/usr/local/opnsense/scripts/modsecurity/crs.py install-archive <archive> <sha256>`.
The page then says it was installed by hand.

## What it does not do

- **change the web GUI** - its port, its interfaces, its redirect: a port it holds is refused;
- **add a firewall rule**, or a port forward;
- **inspect what a site sends back** - responses pass unread (`SecResponseBodyAccess Off`, as in the first
  lab), so the Core Rule Set's rules on responses do not run;
- **take a JSON or XML body apart** - a form's fields are inspected one by one, whatever way it is sent. A body
  in JSON or XML is not split into its values: a few of the Core Rule Set's rules look at it as one text, and
  the ones for SQL injection and scripts do not. An attack inside such a body passes;
- **HTTP/2 or WebSocket** - Apache speaks HTTP/1.1, to clients and to backends;
- **limit a flood of connections** - each request is read within bounds (`mod_reqtimeout`: the headers in 20
  to 40 seconds, the body at 500 bytes a second), so a slow client frees its worker; how many connections
  one address may open is pf's to limit, by a rule's maximum connections from one source;
- **touch the coprocessor** - nothing of os-xgs-npu is asked or changed.

## Not yet, and why

- **the Core Rule Set's releases** - none is published yet: the project's signing repository has no job for
  them yet, of the 4.25 line or of the newest of 4. Until then Install says the line has no release, the
  daily follow finds none, and the lab installs one by hand.
- **an exclusion by tag, or by a parameter's pattern** - `ctl:ruleRemoveByTag`, `ARGS:/regex/`: the
  Exclusions tab takes rule ids and names as they are written.
- **the second part on a plain OPNsense** - not run yet: it waits for the lab's virtual machines to be
  started, which needs administrator rights on the machine that hosts them. So do the TLS points there.
- **one boot of the XGS 136 without an answer** - of four boots of the XGS 136 with the second part's
  configuration on 2026-11-30, the first left the box without an answer on F1 for 12 h 43 min, and why is not
  known; the three boots after it answered on F1 again within about 2 minutes. Apply's times there, the cost
  of each level and the package were run then too ([What is tested](#what-is-tested)).
- **the lab** - run on 2026-11-20 on the second XGS 3300, the XGS 136 and a plain OPNsense in plain
  HTTP ([What is tested](#what-is-tested)); TLS - a site's certificate, an HTTPS backend's - run on
  the second XGS 3300 and the XGS 136 on 2026-11-22, with test certificates made on each box. What
  was tried: a site behind the firewall, known attacks - SQL injection, a script tag, a path with
  `../` - refused in Blocking and logged in Detection only, ordinary requests passing, each finding
  in the log with its rule id; on the second XGS 3300, the XGS 136 and a plain OPNsense. Not
  measured yet: false positives on real sites; the grid's refusal shown in OPNsense's dialog;
  what an audit record's rule messages (part H) hold of a masked header; TLS's cost.

## What is tested

**The second part** - on 2026-11-22, and again on 2026-11-30 at its last commit, from the branch of
[#4](https://github.com/AbdelmonemAwad/os-modsecurity/pull/4), which became 1.0.2, away from an appliance, under Python 3.14, PHP 8.5 and node 24: `tools/test-setup.py` 306 checks (the shared table of rule ids, content types and body limits; each
site's methods, further content types and limits read and refused as the model refuses them; the exclusions
given to Apache and those left out by their reasons, at most 999; the paranoia rule with a site's methods and
content types after the Core Rule Set's own, and a site of none of its own as the first part wrote it; the
exclusion rules after the sites' marker and before the Core Rule Set, chained to a path, a target off each
rule; the limits in the virtual hosts; the status's exclusions left out and the line followed);
`tools/test-crs.py` 85 (the newest of 4, the line a version is of, Install of the newest of 4 and back to 4.25,
never an older release of a line, an archive by hand of the line followed, and the daily follow - off, not by
itself, of another line, nothing installed, installed and applied, the newest already there, unsigned - each
kept for the page); `tools/test-incidents.py` 20 (audit logs written as ModSecurity 2.9 writes them in JSON:
blocked, detected and logged for its status, each rule once with its id, the evaluation and reports left out, a rule that could not run no finding,
the score, a site by a name, by a wildcard and none, the one target of every finding and none where one finding has no target, no query, header or
matched text passed on, newest first across days, the rows and bytes read bounded); `tools/test-model.php` 217
(an exclusion's ids, a range with a name, the further content types and the body limits refused on their
fields, only where they changed; the model's methods, lines, rules never taken away and bounds in step with
common.py; the masks); `tools/test-mvc.php` 54 (a site an exclusion names refused at its delete, the Exclusions grid's API and its switch refused with the
model's words, the Incidents grid's rows plain values from the incidents script, the configd actions);
`tools/test-page.js` 83 (the exclusions not given to Apache, the line followed and its last check, the
Exclusions and Incidents grids, a row's Exclude adding an exclusion not enabled); and every check of the first
part again, `tools/test-install.py` 57 among them (post-deinstall leaving the directories of the package's
files to pkg; install.sh, as the package's post-install, running the model's migrations after the files are
laid down and before the Apply). 246 strings the GUI shows are in `source.json`; all 246 have their
Arabic in opnsense-arabic's main since 2026-11-30 (`tools/check-strings.py`: 0 without Arabic, 0
unused); main's checks gave each of these counts again on 2026-12-21, after 1.0.3. Thirteen faults planted one
at a time - the rules never taken away not asked, a query kept in a row's path, the scores'
evaluation taken as a finding, a site Apache is not given taken for a record, the exclusions after
the Core Rule Set, an older release taken in a line, the daily follow while off, a range with a name
saved, the exclusions' switch unchecked, an exclusion from an incident added enabled, the methods
written for every site, a limit without files above the one with them given, a value of no kind
passed to the grid - each was caught.

The test of the second part, on the second XGS 3300, the XGS 136 and a plain OPNsense, as a
user meets it: a site behind the firewall in Detection only, an SQL injection, a script tag and a
`../` path sent, each shown in the Incidents tab as detected with its rule id (942100, 941100,
930100), its site, its path without the query and its score; in Blocking the same refused with 403
and shown as blocked, an ordinary request passing and not shown; a row's Exclude adding the
exclusion not enabled, enabled and applied, and the same request then passing in Blocking while
another attack on the same site is still refused; an exclusion with a path and one with a parameter
taking the rule away only there; a range in `ctl:ruleRemoveById` taken by ModSecurity 2.9.15; an
exclusion of 949110 refused at the save; PUT and DELETE refused in Blocking until the site's methods
have them, then passing; `text/plain` refused until it is a further content type; a site's own body
limits refused above and taken below, in its virtual hosts (`SecRequestBodyLimit` in a virtual
host's scope); the Incidents tab's time with 1,000 rows and with a large day file; and the daily
follow by its configd action - with no release published, it says so and changes nothing.

On the second XGS 3300 (its coprocessor on vendor version 22) and the XGS 136 (vendor version 21), both on
OPNsense 26.7.9_1, on 2026-11-22 between 04:38 and 05:10 UTC, from that branch: each box from one without the
plugin or Apache, the plugin installed by `install/install.sh` from a tree of the branch, the Core Rule Set
v4.25.2 installed by hand (the sha256 of the first lab's, 27 rule files), the site's backend on the firewall itself and
the requests sent across F1 - every point below on both boxes unless one is named. The Incidents tab and the
Exclude button were run through the page's own API, with the fields the page's script sends; the page was
not opened in a browser.

- **Detection only** - the three attacks answered 200 and shown as detected: 942100 (score 5), 941100 with
  three more (20) and 930100 with one more (15), each with its site and its path without the query; the plain
  request not shown; the query and the matched text in no answer of the API;
- **Blocking** - the plain request 200, the three attacks 403 and shown as blocked; a host no site names 403
  and shown as logged, with no Exclude;
- **a row's Exclude** - saved not enabled (942100, path /q, the parameter id) and the request still 403; once
  enabled and applied, `/q?id=` with the SQL injection 200, while `/r?id=`, `/q?x=` and the script tag stayed
  403;
- **a path and a parameter** - an exclusion for /q took /q and /q/sub, never /qx or /query; one for /api/
  took /api/x, never /apix; one for the parameter comment let a script tag in it pass, and the same in q stayed
  403;
- **a range** - 941000-941999 written as one `ctl:ruleRemoveById`, `httpd -t` good: the script tag passed and
  the SQL injection was still refused; with the exclusion deleted, 403 again;
- **rules never taken away** - 949110, 940000-950000, 901001, 18001 and 980170 each refused on the rules field
  at the save (on the second XGS 3300 also 959100 and 19001, and through the API's add);
- **methods and content types** - PUT, DELETE and PATCH 403; with PUT and DELETE added to the site's methods,
  both 200 and PATCH still 403; `text/plain` 403, then 200 as a further content type, an unlisted type still
  403;
- **body limits** - limits above the bounds refused at the save; on the second XGS 3300, 1 MiB with 64 KiB
  written as `SecRequestBodyLimit 1048576` and `SecRequestBodyNoFilesLimit 65536` in the site's virtual host,
  and in Blocking a 50 KiB form 200, a 100 KiB form 413, a 512 KiB file 200, a 2 MiB file 413 (on the XGS 136
  1 MiB with 16 KiB: an 8 KiB form 200, a 20 KiB form and a 1.6 MB file 413), each 413 shown as blocked; in
  Detection only ModSecurity 2.9.15 still refuses a form above the limit with 413 and answers a file above it
  with 500, with the site's limits and with the defaults, which the site's help now says;
- **the Incidents tab's time** - 1,000 rows in 0.44 s (the second XGS 3300) and 0.28 s (the XGS 136); a day
  file of 100 MiB (11,126 records) read up to its 64 MiB bound in 0.44 s, and one of 69 MB in 0.36 s; a page
  of 50 rows through the API in 0.40 to 0.41 s;
- **the daily follow** - off: nothing checked; on, with no release published: it says so, config.xml and the
  rules in use unchanged;
- **on the second XGS 3300 also** - an enabled exclusion of a disabled site left out of Apache's
  configuration and named in the status; a site an exclusion names refused at its delete, with the
  exclusion's name; a 2 MiB binary upload that reached PCRE's match limit in 932250 and 932260 not shown as a
  finding;
- **a paranoia level above 1** - a site at level 2 gave 920230 on `%2541` (detected, score 3) where the site
  at level 1 gave none; level 4 written and a plain request passing;
- **the removal** - `install/uninstall.sh` took away the plugin and all five packages its install had
  brought, and left nothing of the plugin; each box put back as found after it.

Five faults were found there, fixed in that branch and run again on the boxes: an exclusion's path taken as
a bare prefix (/q took /qx); a 413 for a body above the limit shown as detected or logged, not blocked, in
either mode; a rule ModSecurity could not run (PCRE's match limit) shown as a finding; a site an exclusion
names deleted, leaving the exclusion pointing at nothing; the removal leaving apr, gdbm and yajl.

On the second XGS 3300 again, on 2026-11-29 between 16:02 and 16:26 UTC, from that branch with the code of
2026-11-22, the plugin installed by `install/install.sh` from a box without it or Apache (rc 0 in 8 s, the
five packages from OPNsense's repository):

- **a boot with the second part's configuration** - www in Blocking at level 1 with one enabled exclusion
  (942100, the parameter id, under /q), shop in Detection only at level 2, then a reboot: ssh back 163 s
  after the reboot command, Apache running by itself on F1's two addresses, port 8080 only, the status
  naming 2 sites and 1 exclusion; with the backend down a plain request 503 and an attack 403; with it up a
  plain request 200, the excluded request 200, the same attack under /r or in another parameter 403, the
  script tag 403, shop's level-2 request 200, a host no site names 403, nothing on 8080 at the management
  interface's address;
- **times** - Apply as a reload 0.70 to 0.71 s, as a start 0.80 to 0.81 s, `httpd -t` 0.11 to 0.12 s, three
  times each; 2 processes, 109,984 KiB resident (the first part alone: 109,484 KiB);
- **the cost of each paranoia level** - Apache's `ab` on the firewall itself with keep-alive, a plain GET of
  the site, every answer 200; the client, Apache and the backend share the box's 8 host cores, so it is not a
  load test:

  | Mode, level | Connections, requests | Requests a second | Mean | p50 / p90 / p99 | Apache's processor time a request |
  |---|---|---|---|---|---|
  | Detection only, 1 | 1, 2,000 | 189.4 | 5.28 ms | 5 / 5 / 6 ms | 4.835 ms |
  | Detection only, 2 | 1, 2,000 | 134.2 | 7.45 ms | 7 / 7 / 9 ms | 6.735 ms |
  | Detection only, 3 | 1, 2,000 | 126.1 | 7.93 ms | 8 / 8 / 9 ms | 7.465 ms |
  | Detection only, 4 | 1, 2,000 | 124.3 | 8.05 ms | 8 / 8 / 9 ms | 7.580 ms |
  | Blocking, 1 | 1, 2,000 | 175.7 (again: 189.7, 189.8) | 5.69 ms | 5 / 6 / 7 ms | 4.845 ms |
  | Blocking, 4 | 1, 2,000 | 123.9 | 8.07 ms | 8 / 8 / 9 ms | 7.605 ms |
  | Blocking, 1 | 4, 4,000 | 803.3 | 4.98 ms | 5 / 6 / 6 ms | 4.427 ms |
  | Blocking, 4 | 4, 4,000 | 541.9 | 7.38 ms | 7 / 9 / 10 ms | 6.870 ms |

  For comparison, the same Apache with the rule engine off: 2,095.6 a second on one connection and 3,046.4 on
  four, 0.16 to 0.17 ms of processor time a request; the backend alone 3,191.6. With four connections the host
  was 49% idle. By Apache's processor time, level 1 comes to about 207 requests a second for each host core;
  the fifth card's figures are the first lab's, with the client across F1;
- **the package** - `tools/make-package.sh` built os-modsecurity-1.0.1.pkg (70,281 bytes, 33 files). Two
  faults were found: on a box without Apache `pkg add` stopped at "Missing dependency 'ap24-mod_security'"
  and installed nothing, as make-package.sh did not say to install the two packages first; and `pkg delete`
  printed 16 `unlinkat(...): No such file or directory` lines, as post-deinstall removed the package's own
  directories before pkg did. Both fixed in that branch (released 1.0.1 has the second);
- the box put back as found after it.

On 2026-11-30 between 03:19 and 03:22 UTC, from that branch at c39f82d, the package again on the second
XGS 3300, from a box without the plugin or Apache: make-package.sh exit 0 in 1 s (70,285 bytes, 33 files),
ending with `pkg install apache24 ap24-mod_security` before `pkg add`; that install exit 0 in 8 s; `pkg add`
exit 0 in 2 s, the page and its menu there, the plugin off; `pkg delete os-modsecurity` exit 0 in 2 s with no
`unlinkat` line, nothing of the plugin left after it, the two packages still installed until deleted by
name; the box put back as found.

On the XGS 136 (its coprocessor on vendor version 21, OPNsense 26.7.9_1, 4 host cores), on 2026-11-30 between
00:48 and 00:51 UTC, from that branch with the code of 2026-11-22 installed the same way (rc 0 in 12 s): the
same configuration as the second XGS 3300's boot applied (2 sites, 1 exclusion, Apache on F1's address, port
8080 only), and before the reboot a plain request 200, the excluded request 200, the same attack under /r or
in another parameter 403, the script tag 403, shop's level-2 request 200. Then a reboot with the IPsec tunnel
to the second XGS 3300 up: the box booted completely - no panic, no new crash dump, every service
started, the plugin's boot task run - but gave no answer over IP on F1 for 12 h 43 min: its address
answered ARP, and ping, ssh, 443 and 8080 nothing, while another of its ports still answered the
second XGS 3300 and pf logged no block on F1. A reboot from its web GUI at 13:34 UTC brought F1
back. The cause is not known. The plugin's only work at boot is one Apply, every step of it bounded
by a timeout and run after the filter and ssh are set up; it ran the same way in that boot and in
the three after it, which all answered on F1 again (below).

On the XGS 136 again, on 2026-11-30 between 13:42 and 13:52 UTC, the box as that reboot left it:

- **a boot with the second part's configuration** - the reboot from the web GUI, with the configuration
  above: the plugin's boot task at 13:36:09 UTC, ssh over F1 from 13:36:22; read at 506 s of uptime: Apache
  running by itself on F1's address, port 8080 only, 2 processes, the status naming 2 sites (1 in Blocking,
  1 in Detection only) and 1 exclusion, `httpd -t` good; with the backend down a plain request 503 and an
  attack 403; with it up a plain request 200, the excluded request 200, the same attack under /r or in
  another parameter 403, the script tag 403, shop's level-2 request 200, a host no site names 403; nothing on
  8080 at the LAN's address or on loopback;
- **times** - Apply as a reload 0.67, 0.66 and 0.66 s, as a start 0.74, 1.10 and 0.75 s, `httpd -t` 0.11 s
  three times; 2 processes, 110,160 KiB resident;
- **the cost of each paranoia level** - as on the second XGS 3300, Apache's `ab` on the firewall itself with
  keep-alive, a plain GET of the site, every answer 200; the client, Apache and the backend share the box's
  4 host cores, so it is not a load test:

  | Mode, level | Connections, requests | Requests a second | Mean | p50 / p90 / p99 | Apache's processor time a request |
  |---|---|---|---|---|---|
  | Detection only, 1 | 1, 2,000 | 214.6 | 4.66 ms | 4 / 5 / 8 ms | 4.180 ms |
  | Detection only, 2 | 1, 2,000 | 158.7 | 6.30 ms | 6 / 7 / 10 ms | 5.765 ms |
  | Detection only, 3 | 1, 2,000 | 139.2 | 7.19 ms | 7 / 9 / 13 ms | 6.665 ms |
  | Detection only, 4 | 1, 2,000 | 136.7 | 7.32 ms | 7 / 9 / 14 ms | 6.785 ms |
  | Blocking, 1 | 1, 2,000 | 209.2 (again: 205.9) | 4.78 ms | 4 / 6 / 8 ms | 4.275 ms |
  | Blocking, 4 | 1, 2,000 | 124.5 (again: 139.8) | 8.03 ms | 7 / 9 / 14 ms | 6.905 ms |
  | Blocking, 1 | 4, 4,000 | 536.0 | 7.46 ms | 7 / 8 / 13 ms | 6.157 ms |
  | Blocking, 4 | 4, 4,000 | 356.8 | 11.21 ms | 11 / 12 / 19 ms | 9.843 ms |

  The first Blocking level-4 run had one request of 957 ms; run again, 139.8 a second and 6.620 ms. For
  comparison, the same Apache with the rule engine off: 2,098.4 a second on one connection and 2,679.8 on
  four, 0.175 and 0.190 ms of processor time a request; the backend alone 3,478.4. With four connections the
  host was 4 to 5% idle, so those two rows are bounded by the box's 4 cores;
- **the package** - from a box without the plugin or Apache, at c39f82d: make-package.sh exit 0 (70,294
  bytes, 33 files), naming `pkg install apache24 ap24-mod_security` first; that install exit 0 in 10 s (5
  packages from OPNsense's repository); `pkg add` exit 0 in 2 s with no "Missing dependency" line, the page,
  its menu and its 8 configd actions there; `pkg delete os-modsecurity` exit 0 with no `unlinkat` and no "No
  such file" line, nothing of the plugin left; the two packages deleted by name after it, the box's packages
  as before. make-package.sh said "commit unknown" there, and its SHA256 could not be built again (below);
- the box put back as found after it; os-xgs-npu's verify.sh: 15 passed, 0 failed, 1 to look at.

Two faults were found in that run, both fixed in that branch:

- **the install by hand left the settings' section at version 0.0.0** - `install/install.sh` did not run the
  model's migrations, which the package's post-install runs, so at the next boot OPNsense's migrations saved
  config.xml (seen at the first boot above, at 00:52:34 UTC), a revision no one made. Read, not tested, as a
  cause of that boot's silence on F1. install.sh now runs them;
- **a package built from a `git archive` tree** said "commit unknown", and no two builds had the same SHA256 -
  from a checkout either: the package's file list kept each staged file's own time. make-package.sh now reads
  the commit and its date from the tree's `.source-commit` where there is no `.git`, and gives the staged files
  the commit's date.

On a FreeBSD 15.1 build machine with pkg 2.8.4, not an appliance, at 198eda5: built from a git clone, from a
`git archive` tree with its `.source-commit` in another time zone, from one with every file touched, and from
one stamped with GitHub's UTC form of the date: commit 198eda572 and the same SHA256 all four times. The
script before it, on the same tree: "commit unknown" and a new SHA256 at each build.

Both fixes again on the boxes, on 2026-11-30, from that branch at 198eda5, each box from one without the
plugin, Apache or the settings' section, the plugin's tree copied to it and `install/install.sh` run - on
the second XGS 3300 between 14:09 and 14:13 UTC, on the XGS 136 between 16:02 and 16:05 UTC:

- **the install** - rc 0 in 7 s (the second XGS 3300) and 4 s (the XGS 136); its output says "Migrated
  OPNsense\ModSecurity\ModSecurity from 0.0.0 to 1.0.0" once, with one save of config.xml; the section at
  1.0.0 at once and no migration left of any plugin; OPNsense's migrations run again: nothing, config.xml
  unchanged;
- **the package** - make-package.sh 70,281 bytes, 33 files, "commit 198eda572" and SHA256
  0e8d6fca87941dbda2ce6bfaa6239300acef1f68c499e014ed9b7d8eae2a7d9a from the tree and from a copy with every
  file touched, on both boxes, the same as the build machine's; `pkg install apache24 ap24-mod_security`,
  `pkg add` and `pkg delete` exit 0, no "Missing dependency" and no `unlinkat` line, nothing of the plugin left;
- each box put back as found; verify.sh 10, 0, 1 on the second XGS 3300 and 15, 0, 1 on the XGS 136.

On the XGS 136, on 2026-11-30 between 17:56 and 18:06 UTC, two reboots with the second part's configuration
(2 sites, 1 exclusion, as in the first boot above), each with `sync` and `shutdown -r now`, the IPsec tunnel
with no SA:

- **with the code of 2026-11-22** - ssh and ping on F1 again 127 s after the reboot; the boot before ended
  clean, no panic, watchdog or debugger line, no new crash dump, the reset a software reboot; config.xml as
  before the reboot; the plugin back by itself, with every answer as at 13:43 above;
- **the first boot after an install by hand of 198eda5** - F1 again after 128 s, the same clean boot;
  config.xml as before the reboot, with no new backup: the boot saved nothing, where the first boot above
  saved at 00:52:34 UTC; the section at 1.0.0, no migration left; every answer as above;
- the box put back as found after each; verify.sh 15, 0, 1 each time.

**The first part** - on 2026-11-20, from the branch of [#1](https://github.com/AbdelmonemAwad/os-modsecurity/pull/1), which became 1.0.0, away from an appliance - the checks, run under Python 3.14, PHP 8.5 and
node 24:

- **the Apply** - `tools/test-setup.py`, 238 checks: host names, wildcards and backends read as the model
  reads them - one table with `tools/test-model.php` (`tools/fixtures/cases.json`) - and the web GUI's
  listeners and where they meet the plugin's ports; a config.xml as OPNsense 26.7 writes it
  (`tools/fixtures/config.xml`, every address a documentation one), its certificates and keys made by
  OpenSSL at each run; the sites given to Apache and those left out with their reasons, a name taken twice
  or under a wildcard; the certificates written with their chain, the keys 0600, nothing else kept once
  Apache took the configuration; Apache's configuration rendered from the templates - its listeners, the
  catch-alls, each site's mode, its paranoia rule matched as Apache matches its names, the redirect to
  HTTPS, an HTTPS backend checked or not, a wildcard-only site's ServerName, the JSON audit log, and nothing
  of an unchecked config.xml in it, `mod_reqtimeout`'s bounds, `retry=5`, the MPM's notices in the log, the
  Core Rule Set by its version's directory; the dialog's help said as the configuration does it - the
  backend's name check, the request body's limits; Apply's every way - off, each refusal (the packages, a
  module, `mod_reqtimeout` among them, the Core Rule Set, one port for both kinds, the web GUI's ports, no
  address, no site), Apache's test failing and the files put back, the start, the reload waited for until
  Apache's log says it is done, Apache gone after a reload - the files and certificates before put back and
  started again, or stopped where they do not start - and a start that fails, the files put back and
  nothing else started - and one at a time; a renewed certificate taken by the daily check and put back
  where Apache does not survive it; the logs' days and their total size; listen.php's addresses through a
  stand-in of `interfaces_addresses()`; the page's status in each state, the web GUI's interfaces by their
  descriptions;
- **the Core Rule Set** - `tools/test-crs.py`, 70 checks: releases made here and signed with throwaway keys -
  the newest of the line, a manifest refused for each field it must have, a key the firewall does not hold
  or none, each refusal by its code; a list of releases that holds no branch said as not read; the archive
  refused when it is not the one signed, holds a link, a device, a path outside its top directory, another
  version or too few rules - nothing in use changed; Apache refusing a release; the one before kept, and
  every version a configuration on disk names, an older one taken away; an archive by hand, of the 4.25
  line only; Apply after an install, and the version before made current again when Apply refuses the new
  one; one at a time;
- **the model** - `tools/test-model.php`, 133 checks: Settings and each site checked as a Save checks them,
  each refusal on its field and only where its part changed, a port written 080 and 80 one port, the web
  GUI's interfaces by their descriptions; the model's XML in step with `common.py`;
- **the page's API and the hook** - `tools/test-mvc.php`, 42 checks: the status - an answer that is no
  object, an empty list among them, taken as none - Apply and Install POST only, the grid's rows, the grid's
  switch through the real model and a copy of OPNsense 26.7's `toggleBase()` - a site turned on refused with
  the model's words where a Save would refuse it, one turned off always saved - the service while on, the
  start at boot, a new address followed only on a Listen interface chosen, every configd action asked for
  there, Apply and the install described for Cron;
- **the page's script** - `tools/test-page.js`, 83 checks, under node with a stand-in jQuery: the cards in
  each state, the fifth on an XGS appliance, the ports Apache listens on, the lines under them, each refusal
  of Apply and of Install in the page's words, markup or an entity in a value written as text and made
  plain once, Apply from Settings and from Sites, Install, the grid's columns - about six shown, the rest in
  the column chooser - the line under each empty grid, and the explanations kept in the full help;
- **the installation** - `tools/test-install.py`, 41 checks, in a temporary root: nothing copied without
  Apache and ModSecurity or with a syntax error, every file laid down with its mode and taken away, the menu
  at XGS 67 or under Services, the directories and who reads them, the rc script - start, reload as a
  graceful restart, stop, status, a pid file believed only when its process is this Apache - Apache stopped
  first at a removal, nothing of the plugin left, OPNsense's packages kept, nothing done by the old package
  in an upgrade;
- **the self-update** - `tools/test-self-update.py`, 45 checks, as os-blocklists has it;
- **the strings** - `tools/check-strings.py`: each of the 137 strings the GUI showed then was in
  `source.json`, 24 of them with their Arabic in opnsense-arabic (all 246 of the second part's have it,
  above);
- **the rest** - every installed file removed by the uninstaller (`tools/check-uninstall.sh`), `php -l`,
  `py_compile` and pyflakes, `sh -n`, XML and JSON, nothing private, no Arabic in the code, the copyright
  line; and, by hand, the page kit (kit).

Fifteen faults planted one at a time - the GUI's redirect port forgotten in either reading, a wildcard
that takes nothing, a refused configuration not put back, certificates taken away before Apache's test,
paranoia rules that do not stop at the first match, a release taken unsigned, an archive taken whatever its
SHA-256, a link in an archive, the pinned key not asked, a site checked though unchanged, a line written as
HTML, Apply by GET, the rc script believing any pid, the removal leaving the Core Rule Set - each was caught.
So was each of the 31 changes of the first part's fix round, undone one at a time: the files before not put
back after a reload or a start Apache did not survive, the reload taken as done at once, `mod_reqtimeout`
left out, the grid's switch saved unchecked, a renewed certificate not taken, Install's and Apply's codes
dropped, a refused Apply keeping the new rules, and the rest.

Measured first, on the second XGS 3300 (its coprocessor on vendor version 22; its lab, 2026-11-20,
Apache and the Core Rule Set v4.25.2 as that lab configured them, not this plugin): in Detection only an
SQL injection, a script tag and a path with `../` passed and were logged with rule ids of 942, 941 and
930; in Blocking the three were refused with 403 and a plain request answered 200; the audit log in JSON
with the ids; the rates above; and `pkg delete` of the two packages leaving nothing behind (`pkg
autoremove` then takes apr, gdbm and yajl, which they brought).

On the appliances and a plain OPNsense, the same day, after one review and one round of its fixes, from that
branch at 39122e2, as a user meets it - the second XGS 3300 (os-xgs-npu installed), the XGS 136 and a plain
OPNsense in qemu without os-xgs-npu - in plain HTTP (TLS below, on 2026-11-22), each box put back as found
after it:

- **the packages and the rules** - apache24 and ap24-mod_security from OPNsense's own repository (5 packages,
  mod_reqtimeout there); the Core Rule Set v4.25.2 installed by hand, its signature good by the pinned key and
  its sha256 the first lab's, 27 rule files; Settings' Install says, in its own words, that no release of the 4.25
  line is published for the plugin yet, and changes nothing;
- **the web GUI** - a port the GUI holds refused, with the message on how to move the GUI, config.xml unchanged;
- **one site, Detection only** - Apply 0.7 to 0.8 s, Apache running on F1's addresses alone; an SQL injection,
  a script tag and a `../` path answered and logged with 942100, 941100 and 930100; every audit record JSON,
  Authorization and Cookie masked;
- **Blocking** - the three refused with 403 and a plain request 200; a host no site names 403 by the
  catch-all; a 200 KiB form and a 13 MiB file 413; in Detection only a plain form and an SQL
  injection in a form 200, the 200 KiB form 413 and the 13 MiB file 500, as that lab measured them;
- **two sites** - each its own record (920230 in shop's, not www's); a host name of another site refused at the
  save; a configuration Apache refuses: Apply refused ("config") and Apache left running the one before;
- **the listeners** - a change of F1's address applied again and another interface's not; every address; no
  Listen interface, no Apply; a slow client given 408 within
  40 s (21.1 s);
- **a boot** - Apache running after it, the plain request 200; a reload 0.7 s, a start 0.8 s, `httpd -t` 0.12 s,
  2 processes, 109,428 KiB resident;
- **its cost** - 2000 requests one at a time on the second XGS 3300: 135 a second in Detection only (p50 7.03
  ms), 133 in Blocking (p50 7.11 ms); no flow of the sites' ports in the coprocessor's hardware;
- **the rest** - the audit log pruned by its age; the backend down: 503, then 200 within a second of it coming
  back; off: no Apache and gone from System: Services; the removal and a package built, added and deleted
  leaving nothing, the two Apache packages kept until deleted by name.

The lab's first runs found faults of the lab's own scripts alone (configd's name for an action with a dot, a
check reading a line the next call had written over, a field off by one, the GUI's redirect left on port 80
when the GUI moved, a console command too long); fixed there and run again. The plugin showed none.

Found after the release, the same evening: 1.0.0 did not install on an appliance without Apache. os-xgs-npu's
update installs every plugin an appliance never had, and on the second XGS 3300 and the XGS 136 this one's
install.sh stopped and asked for `pkg install apache24 ap24-mod_security` to be run by hand - the lab above
had installed both packages before the plugin, so an owner's way was never run. Since 1.0.1 install.sh
installs them itself. Run on both appliances from a box without Apache, as the update runs it: with no
repository it could reach, it said so and left nothing installed; then the five packages and the plugin,
in 3 and 4 s; again over it, no package installed twice; the removal took away the two packages it had
installed, and the plugin.

TLS, on the second XGS 3300 and the XGS 136 on 2026-11-22 (above), with self-signed test certificates made on
each box and taken away after it: a site's certificate served on 8443, an SQL injection 403 over HTTPS, the
plain HTTP request sent there with 301, TLS 1.1 refused and 1.2 and 1.3 taken, the key 0600; an HTTPS backend
whose certificate is not trusted, or is for another name, answered 500 (not 502), the same with the check off
200, one for the site's own name 200; a port another server holds: Apply refused ("restored"), the
configuration before kept and Apache answering on it, and a start that fails there leaving Apache stopped
with the configuration before; a certificate renewed in place in System: Trust served only after the daily
check, which reloads Apache, config.xml unchanged.

On the second XGS 3300 on 2026-12-29, with OPNsense 26.7.11, 1.0.4 first and then this code. The site was the
lab's own in Detection only, its backend the firewall's web interface, and in place of the Core Rule Set stood
thirteen files made for the trial, one of them with a rule for `' OR '1'=`:

- **a new HTTP port that another program holds, while requests name "configured -- resuming normal
  operations" in their path** - 1.0.4 said "Apache reloaded with 1 site" while Apache had ended and no site
  was published; this code says "Apache could not run the new configuration", with Apache's own line, and the
  configuration before runs again on 8088;
- **the same with no room left in the plugin's folder** - with 1.0.4 the answer was that the configuration
  before had been put back, while Apache ran the new one, on the new port; this code says that Apache
  started, and names the new one in the answer;
- **an Apply asked for while another one holds the lock** - 1.0.4 answered "busy" at once; this code waited
  8 seconds for a lock held 8 seconds and applied, and answered "busy" after 30 seconds for one held 40;
- **the page** - its five tabs without an error in the browser's console. With no answer to the save in
  Settings 1.0.4 left "Applied. Sites published: 1." standing, and with none to an Apply an empty line; this
  code says "No answer could be read." both times. Exclude on an incident added its exclusion, not enabled;
  the dialogs of a site and of an exclusion said what was missing; and the exclusion was removed again.

Not tested: false positives on real sites; the page's pictures; a plain OPNsense for the second part and for
TLS (the lab's virtual machines wait to be started, which needs administrator rights on the machine that hosts
them). Not known: why
the XGS 136's first boot with the second part's configuration, on 2026-11-30, left it without an
answer on F1 for 12 h 43 min; the three boots after it, with the same configuration, did not.

## Installation

It is not in the OPNsense plugin repository, so there is no `pkg install os-modsecurity`. Install one of its
signed [releases](https://github.com/AbdelmonemAwad/os-modsecurity/releases):

- **From XGS: Updates' Plugins tab**, with os-xgs-npu 0.2.0-alpha.1 or later: Install takes the latest
  release only as signed with the project's release key, and runs its `install/install.sh` - 1.0.1 or later
  where Apache is not installed yet, as 1.0.0 stopped there. os-xgs-npu's own update installs it the same
  way.
- **By hand**, anywhere else: take three files of the latest release - `os-modsecurity-<tag>.tar.gz`,
  `release.json` and `release.json.sig` - and the release key's public half, `xgs-release-key-13ed7f86.pub`,
  from this repository's `src/opnsense/scripts/modsecurity/release-keys/` (its fingerprint is on
  [Is your copy official?](https://npuforge.org/official/#signed-releases)). In the folder that holds them,
  as root:

  ```sh
  openssl pkeyutl -verify -pubin -inkey xgs-release-key-13ed7f86.pub -rawin -in release.json -sigfile release.json.sig
  sha256 os-modsecurity-<tag>.tar.gz
  tar -xzf os-modsecurity-<tag>.tar.gz -C /root
  sh /root/os-modsecurity-<tag>/install/install.sh
  ```

  Run the last two lines only when OpenSSL answers "Signature Verified Successfully" and `sha256` prints the
  digest that `release.json` gives as `sha256` - the checks an update makes.
- **From the release's package** - below.

The installer installs OPNsense's packages `apache24` and `ap24-mod_security` when they are not
there, and stops, with nothing of the plugin copied, when the firewall cannot install them from
OPNsense's repository. It checks the PHP with `php -l` and the Python with `py_compile` before
anything is copied, copies `src/` onto `/usr/local`, puts the page in the menu (`place-menu.sh`: XGS
with os-xgs-npu, Services without), and stops Apache, or applies again where the plugin is on: no
site is published until it is turned on in Settings and the Core Rule Set is installed. Safe to run
again: the settings in config.xml and the Core Rule Set installed are kept, and where the disk has no room
for the new files, the ones before stay as they were.

The `install/uninstall.sh` of the tree installed, `sh
/root/os-modsecurity-<tag>/install/uninstall.sh`, stops Apache and removes the plugin's files, its
menu entry and everything it wrote: Apache's configuration and the certificates exported for it, the
Core Rule Set, its logs and what it last did. The settings stay in config.xml. `apache24` and
`ap24-mod_security` go too when `install/install.sh` installed them and no other package needs them,
and stay otherwise; so do the packages pkg brought with them then (apr, gdbm, yajl) - each once
nothing else needs it, and only where it was not there before and no one installed it by name since.

**From the release's package**, `os-modsecurity-<version>.pkg`, which `release.yml` builds in a
FreeBSD virtual machine for each release, as os-blocklists does. The release key does not sign the
package; GitHub signs it as a file of the release, and `gh release verify-asset <tag>
os-modsecurity-<version>.pkg -R AbdelmonemAwad/os-modsecurity` checks it. `pkg add` takes a package
file's dependencies only from the file's own folder, never from OPNsense's repository: where Apache
is not installed, it stops at "Missing dependency 'ap24-mod_security'" and installs nothing. So the
two packages come first, as make-package.sh says when it ends:

```sh
pkg install apache24 ap24-mod_security
pkg add ./os-modsecurity-<version>.pkg
```

`pkg delete os-modsecurity` leaves the two packages installed.

### Building from main (development, unsigned)

`main` is not a release, and nothing signs it. To try it, from a checkout of this repository, on the
firewall, as root: `sh install/install.sh`, removed again by `sh install/uninstall.sh`; or build a package
from the checkout with `tools/make-package.sh`, which ends by naming the two packages to install first.

## Updates

As os-blocklists: taken by hand, to this repository's **releases** - from **XGS: Updates**, its *Plugins*
tab, where an os-xgs-npu that lists this plugin is installed, or by running
`/usr/local/opnsense/scripts/modsecurity/self-update.py` (`check` to ask). A release is installed only as
signed with the project's release key (`release.json` and its Ed25519 signature, the public key in
`release-keys/`), only forward, by the `install/install.sh` it carries. No cron entry runs it. The Core Rule
Set's releases, `crs-<version>`, are never this repository's latest: the self-update does not see them, and
the plugin's own daily follow of its line takes them ([Where the rules come from](#where-the-rules-come-from)).

## Where it fits

It is one part of the [os-xgs-npu](https://github.com/AbdelmonemAwad/os-xgs-npu) project, which puts OPNsense on Sophos XGS hardware, and works the way its other plugins do: changes by pull request, a release installed from **XGS: Updates**, its Arabic in [opnsense-arabic](https://github.com/AbdelmonemAwad/opnsense-arabic)'s catalogue. It installs the same on a plain OPNsense. os-nginx and its NAXSI are left as they are.

<!-- selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json -->

## Self-check

At boot, after every update of OPNsense and after every install or update of the plugin, Web Application Firewall looks at
what it relies on in OPNsense as it is on this firewall now: the files, classes, methods, configd actions and
templates its `contract.json` names, and what its own checks read (`configctl modsecurity selfcheck` runs it by
hand). Where something no longer holds, nothing is switched off: the plugin goes on, and OPNsense's
status, the bell in its header, names the part that needs attention, where it is in use, until a later check
passes again: within the hour, at the next boot or after the next update. Each failed check of a part in use is
an error line in the system log under `modsecurity`, which os-xgs-npu's problem reporter sends, keeps or leaves as
its owner chose.

| Part | Where a check of it fails | What it looks at |
|---|---|---|
| Apache's next start | Nothing is stopped: an Apache that runs goes on with what it has loaded, and the sites with it. Each Apply and each renewed certificate is tested with httpd -t before Apache is given it, and where Apache does not survive the reload all the same, the files before are put back and it is started with them again - with the new ones where those do not start, as after an update that moved a module they name - and stays stopped where neither does, which the page says. But once it is stopped, as at a reboot, the sites are not reachable through the firewall until a later check passes. Apache is then started, where it does not run. | Whether an Apply would start Apache now: what it would write, written beside the plugin's own configuration and taken away again, given to Apache's own test (httpd -t), with Apache, its modules and ModSecurity's where the packages lay them down. |

What cannot be looked at for a while - a library of PHP's or Python's left out in the middle of an
update, the firewall short of memory or room - is no failure: every part stays as it is,
a line in the system log says so, and the next hour looks again. What still fails after three hours of that,
with the library still left out, has failed.

The self-checks of all the plugins installed look one after another, so that they do not load the firewall
together; one that has waited half an hour for its turn looks all the same. The record of the
last one is `/var/db/os-modsecurity/selfcheck.json`. It cannot see what no file and no command shows: how OPNsense
behaves with real traffic.

<!-- selfcheck: end -->

## Licence

BSD 2-Clause - see [LICENSE](LICENSE). The Core Rule Set it installs is the OWASP Core Rule Set project's,
under the Apache License 2.0, which travels inside its archive.
