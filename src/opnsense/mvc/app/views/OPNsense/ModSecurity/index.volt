{#
 # SPDX-License-Identifier: BSD-2-Clause
 # Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 # Origin: os-modsecurity (https://github.com/AbdelmonemAwad/os-modsecurity). These lines bind every
 # copy of this file and every work made from it or from any part of it, whole or in excerpt: a
 # port, a translation into any human or programming language, a rewording, a restructuring or a
 # rewrite, and anything an automated system - a machine-learning model, a code or text generator -
 # produces with this file or any part of it as its input. Each such work keeps these lines and the
 # BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 # rewording these lines, or presenting such a work without them, infringes the author's copyright.
 #
 # Services: Web Application Firewall (XGS: Web Application Firewall when os-xgs-npu is installed) - the
 # sites published through this firewall, each received here, inspected by ModSecurity with the OWASP Core
 # Rule Set and passed to its backend: four cards, a fifth on an XGS appliance, the lines under them, the
 # Sites tab, the Exclusions tab - rules taken away for a site - the Incidents tab - what the rules found,
 # from the audit log - and Settings, with the Core Rule Set's install and the line it follows.
 #}

<style>
    /* KIT-CSS-BEGIN */
    .xgs-cards { display: flex; flex-wrap: wrap; gap: 12px; padding: 15px; }
    .xgs-cards.xgs-top { padding: 0 0 15px; }
    .xgs-card { flex: 1 1 200px; min-width: 190px; border: 1px solid rgba(128, 128, 128, 0.25);
                border-inline-start: 4px solid #9e9e9e; border-radius: 3px; padding: 10px 14px;
                background-color: rgba(128, 128, 128, 0.04); }
    .xgs-card.ok { border-inline-start-color: #5cb85c; }
    .xgs-card.warn { border-inline-start-color: #f0ad4e; }
    .xgs-card.bad { border-inline-start-color: #d9534f; }
    .xgs-card .k { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; opacity: 0.6; }
    .xgs-card .v { font-size: 19px; font-weight: 600; line-height: 1.3; margin: 2px 0; }
    .xgs-card .s { font-size: 12px; opacity: 0.7; }
    .xgs-card .fa { opacity: 0.35; float: inline-end; font-size: 18px; margin-top: 2px; }
    .xgs-head { padding-top: 5px; padding-bottom: 5px; font-size: 16px; }
    /* KIT-CSS-END */
    /* A theme's line of one pixel beside a grid's rows makes them wider than the grid, and a bar stood under each
       table: without that line a bar is there when a column is out of view, and it leads to it. */
    .tabulator .tabulator-tableholder, .tabulator .tabulator-tableholder .tabulator-table { border-left-width: 0; border-right-width: 0; }
    /* a title of two words takes two lines; a word is never parted */
    .tabulator .tabulator-header .tabulator-col .tabulator-col-content .tabulator-col-title { white-space: normal; word-break: normal; }
    .ms-lines { padding: 0 0 10px; }
    .ms-lines > div { margin-top: 2px; }
    .ms-foot { padding: 0 15px 15px; }
    .ui-note { padding: 0 15px 10px; }
    .ui-bar { padding: 10px 15px; }
    .ui-bar .pull-right > * { margin-inline-start: 6px; }
    .ms-crs { padding: 0 15px 15px; }
    .ms-crs > div { margin-bottom: 8px; }
</style>

<script>
    $(document).ready(function () {
        /* KIT-JS-BEGIN */
        /* A string as OPNsense's API and Volt's lang._() hand it over - escaped - made plain for .text(). */
        function plain(value) {
            return $('<textarea/>').html(value === null || value === undefined ? '' : String(value)).text();
        }

        /* One card: cls '' (grey, no judgement), 'ok', 'warn' or 'bad'; icon a Font Awesome name. */
        function card(cls, icon, key, value, sub) {
            return $('<div class="xgs-card"/>').addClass(cls)
                .append($('<i class="fa"/>').addClass(icon))
                .append($('<div class="k"/>').text(plain(key)))
                .append($('<div class="v"/>').text(plain(value)))
                .append($('<div class="s"/>').text(plain(sub || ' ')));
        }

        /* Until the first reading: the same cards, their keys, and an ellipsis for every value. */
        function cards_wait(target, keys) {
            $(target).empty();
            $.each(keys, function (i, key) {
                $(target).append(card('', 'fa-ellipsis-h', key, '…', ''));
            });
        }

        /* The selected tab kept in the address, as on OPNsense's own tabbed pages. */
        function keep_tab() {
            if (window.location.hash !== '') {
                $('a[href="' + window.location.hash + '"]').tab('show');
            }
            $('.nav-tabs a').on('shown.bs.tab', function (e) {
                history.pushState(null, null, e.target.hash);
            });
        }
        /* KIT-JS-END */

        /* HELP-BEGIN */
        /* "full help" of a tab: OPNsense 26.7.3 and later opens the help of the form around the switch, and around this one
           there is none. So the page opens what stands in no form, and keeps the switches of its tabs alike. */
        function full_help() {
            const outside = function () {
                return $(this).closest('form[id^="frm"]').length === 0;
            };
            const $switches = $('[id*="show_all_help"]').filter(outside);
            $switches.click(function () {
                const on = $(this).hasClass('fa-toggle-on');
                $switches.toggleClass('fa-toggle-on text-success', on).toggleClass('fa-toggle-off text-danger', !on);
                $('[data-for*="help_for"]').filter(outside).toggleClass('show', on).toggleClass('hidden', !on);
            });
        }
        /* HELP-END */

        /* the service's card, by status.py's state: [class, value, sub-line] */
        const states = {
            'off': ['', "{{ lang._('off') }}", "{{ lang._('no site is published') }}"],
            'packages': ['bad', "{{ lang._('not installed') }}", "{{ lang._('pkg install apache24 ap24-mod_security') }}"],
            'norules': ['warn', "{{ lang._('no rules') }}", "{{ lang._('Install the Core Rule Set in Settings') }}"],
            'nosite': ['warn', "{{ lang._('no site') }}", "{{ lang._('Add one in Sites, then Apply') }}"],
            'failed': ['bad', "{{ lang._('not running') }}", ''],
            'stopped': ['bad', "{{ lang._('not running') }}", "{{ lang._('Apply starts it') }}"],
            'running': ['ok', "{{ lang._('running') }}", '']
        };

        /* why an Apply was refused, by setup.py's code, in the page's language; its detail after it */
        const failures = {
            'packages': "{{ lang._('apache24 and ap24-mod_security are not installed: pkg install apache24 ap24-mod_security') }}",
            'sameport': "{{ lang._('HTTP and HTTPS need a port each.') }}",
            'norules': "{{ lang._('The Core Rule Set is not installed: Install it in Settings.') }}",
            'gui': "{{ lang._('The web GUI listens on a port chosen here:') }}",
            'noaddress': "{{ lang._('The Listen interfaces have no address now:') }}",
            'module': "{{ lang._('Apache has no module the configuration needs:') }}",
            'certificate': "{{ lang._('A site\'s certificate is not in System: Trust with its private key:') }}",
            'config': "{{ lang._('Apache refused the configuration, and runs the one before:') }}",
            'restored': "{{ lang._('Apache could not run the new configuration, and runs the one before again:') }}",
            'start': "{{ lang._('Apache did not run:') }}",
            'busy': "{{ lang._('Another Apply or a Core Rule Set install is running: try again once it ends.') }}",
            'write': "{{ lang._('The configuration could not be written, and Apache was left as it was:') }}",
            'config.xml': "{{ lang._('config.xml could not be read, and Apache was left as it was:') }}",
            'unreadable': "{{ lang._('No answer could be read.') }}"
        };

        /* why Install took nothing, by crs.py's code, in the page's language; its detail - a release's tag, a
           field, a file, Apache's or the system's own words - after it */
        const crs_failures = {
            'busy': "{{ lang._('Another Apply or a Core Rule Set install is running: try again once it ends.') }}",
            'unlisted': "{{ lang._('The list of this plugin\'s releases could not be read:') }}",
            'none': "{{ lang._('No release of the Core Rule Set\'s %s line is published for this plugin yet.') }}",
            'unsigned': "{{ lang._('The newest release is not signed yet:') }}",
            'badsig': "{{ lang._('The release\'s signature does not verify with a release key of this firewall:') }}",
            'nokeys': "{{ lang._('This firewall holds no release key to check a release with:') }}",
            'manifest': "{{ lang._('The release\'s signed manifest is not one this firewall takes:') }}",
            'unreachable': "{{ lang._('GitHub could not be reached:') }}",
            'mismatch': "{{ lang._('The archive is not the one signed:') }}",
            'archive': "{{ lang._('The archive is not one this firewall installs:') }}",
            'refused': "{{ lang._('Apache refused the configuration with this Core Rule Set, so the one before stays in use:') }}",
            'write': "{{ lang._('The Core Rule Set could not be written:') }}",
            'unreadable': "{{ lang._('No answer could be read.') }}"
        };

        function crs_failure(data) {
            const text = crs_failures[data.code];
            if (text === undefined) {
                return plain("{{ lang._('The Core Rule Set was not installed:') }}") + ' ' + plain(data.message);
            }
            return plain(text).replace('%s', plain(data.line || '')) + (data.detail ? ' ' + plain(data.detail) : '');
        }

        function failure(last) {
            if (!last || !last.code) {
                return '';
            }
            const text = failures[last.code];
            if (text === undefined) {
                return plain("{{ lang._('The settings could not be applied:') }}") + ' ' + plain(last.message);
            }
            return plain(text) + (last.detail ? ' ' + plain(last.detail) : '');
        }

        /* why a site is not published: common.check_sites' reason */
        const reasons = {
            'names': "{{ lang._('a host name that is not one') }}",
            'duplicate': "{{ lang._('a host name of a site before it') }}",
            'covered': "{{ lang._('a host name a site before it takes too') }}",
            'backend': "{{ lang._('a backend that is not a URL to pass requests to') }}",
            'certificate': "{{ lang._('its certificate is not in System: Trust with its private key') }}",
            'nohttps': "{{ lang._('a certificate, and no HTTPS port in Settings') }}",
            'nohttp': "{{ lang._('no certificate, and no HTTP port in Settings') }}",
            'types': "{{ lang._('a further content type that is none, or too many') }}",
            'body': "{{ lang._('a request body limit without files above the one with them') }}",
            'many': "{{ lang._('more sites than one Apache is given') }}"
        };

        /* why an exclusion is not given to Apache: common.check_exclusions' reason */
        const ex_reasons = {
            'site': "{{ lang._('its site disabled or not published') }}",
            'rules': "{{ lang._('rule ids Apache is not given') }}",
            'path': "{{ lang._('a path that is not one') }}",
            'target': "{{ lang._('a name that is not one') }}",
            'range': "{{ lang._('a range of rules with a name') }}",
            'many': "{{ lang._('more exclusions than one Apache is given') }}"
        };

        /* what the daily check of the Core Rule Set's line last found: crs.py auto's status */
        const followed = {
            'installed': "{{ lang._('installed the Core Rule Set %s') }}",
            'current': "{{ lang._('the newest release, %s, is installed') }}",
            'off': "{{ lang._('nothing checked: the Web Application Firewall is off') }}",
            'manual': "{{ lang._('nothing checked: the line is not followed by itself') }}",
            'notinstalled': "{{ lang._('nothing checked: no Core Rule Set is installed yet') }}",
            'otherline': "{{ lang._('nothing changed: the Core Rule Set installed is of another line - Install takes the line chosen') }}"
        };

        function count(n) {
            return n === null || n === undefined || n === '' ? '-' : Number(n).toLocaleString();
        }

        function when(ts) {
            return ts ? new Date(ts * 1000).toLocaleString() : '-';
        }

        /* Text already made plain, given to card() - which makes its values plain - as it would come: escaped
           once more, so a message that holds "&lt;" shows it, not "<". */
        function esc(text) {
            return $('<div/>').text(text).html();
        }

        /* the interfaces by their descriptions, or every address */
        function where(list) {
            return list && list.length ? $.map(list, function (i) {
                return plain(i.descr);
            }).join(', ') : plain("{{ lang._('every address') }}");
        }

        /* One quiet line: the text, then the list, plain, as text */
        function line(id, text, items) {
            const $line = $(id);
            if (!items.length) {
                $line.hide().text('');
                return;
            }
            $line.text(plain(text) + ' ' + items.join(', ') + '.').show();
        }

        let current = null;

        /*
         * Four cards: the service, the sites, the Core Rule Set and where Apache listens. A fifth on an XGS
         * appliance: a site behind this firewall runs on its host processor, never in the coprocessor, as
         * measured on an XGS 3300.
         */
        function draw(data) {
            current = data;
            const $cards = $('#ms-cards').empty();
            if (!data || !data.state || data.state === 'unreadable') {
                $cards.append(card('bad', 'fa-shield', "{{ lang._('Web Application Firewall') }}",
                    "{{ lang._('Its status could not be read.') }}", data && data.error ? data.error.message : ''));
                $.each(['#ms-gui', '#ms-skipped', '#ms-ex-skipped', '#ms-error', '#ms-firewall'], function (i, id) {
                    $(id).hide();
                });
                crs_line(null);
                incidents_line();
                return;
            }
            const c = data.counts || {};
            const state = states[data.state] || states.stopped;
            let sub = state[2];
            if (data.state === 'running') {
                sub = plain("{{ lang._('pid %s') }}").replace('%s', String(data.pid));
            } else if (data.state === 'failed') {
                sub = esc(failure(data.last));
            }
            $cards.append(card(state[0], 'fa-shield', "{{ lang._('Service') }}", state[1], sub));

            $cards.append(card(data.enabled && !c.usable ? 'warn' : '', 'fa-globe', "{{ lang._('Sites') }}", count(c.usable),
                c.usable ? plain("{{ lang._('%s blocking') }}").replace('%s', count(c.blocking)) + ' · ' +
                    plain("{{ lang._('%s detection only') }}").replace('%s', count(c.detection)) :
                    plain(c.enabled ? "{{ lang._('none can be published') }}" : "{{ lang._('none enabled') }}")));

            const crs = data.crs;
            $cards.append(card(crs ? '' : (data.enabled ? 'warn' : ''), 'fa-list-ol', "{{ lang._('Core Rule Set') }}",
                crs ? crs.version : "{{ lang._('not installed') }}",
                crs ? (crs.source === 'release' ? plain("{{ lang._('signed release, %s') }}").replace('%s', plain(crs.signed_with)) :
                    plain("{{ lang._('installed by hand') }}")) : "{{ lang._('Install it in Settings') }}"));

            /* the ports Apache listens on while it runs (the last Apply's, which status.py gives with its pid):
               a port with no site of its kind is not listened on; else the ports Settings has */
            let ports = $.map([data.ports.http, data.ports.https], function (p) {
                return p ? String(p) : null;
            });
            if (data.state === 'running' && data.listen && data.listen.length) {
                ports = [];
                $.each(data.listen, function (i, item) {
                    const port = String(item).split(':').pop();
                    if (ports.indexOf(port) < 0) {
                        ports.push(port);
                    }
                });
            }
            const conflicts = data.conflicts || [];
            $cards.append(card(conflicts.length ? 'bad' : '', 'fa-plug', "{{ lang._('Listening') }}",
                ports.length ? ports.join(', ') : '-', esc(where(data.interfaces))));

            if (data.xgs) {
                $cards.append(card('', 'fa-microchip', "{{ lang._('Hardware') }}", "{{ lang._('host processor') }}",
                    "{{ lang._('A site behind this firewall runs on its host processor, never in hardware: measured on an XGS 3300 (vendor version 22), 148 requests a second one at a time through Apache and the Core Rule Set at paranoia level 1, plain HTTP - about 75 a second for each host core, derived from its processor time. On an XGS 136: not measured yet.') }}"));
            }

            $('#ms-firewall').toggle(!!data.enabled);
            line('#ms-gui', "{{ lang._('The web GUI listens on a port chosen here - move it in System: Settings: Administration (another TCP port, or Listen interfaces without the ones chosen here), or choose another port in Settings:') }}",
                $.map(conflicts, function (x) {
                    return String(x.port) + ' (' + (x.interfaces && x.interfaces.length ? $.map(x.interfaces, plain).join(', ') :
                        plain("{{ lang._('every interface') }}")) + ')';
                }));
            line('#ms-skipped', "{{ lang._('Not published:') }}", $.map(data.skipped || [], function (s) {
                const name = s.names && s.names.length ? plain(s.names[0]) : plain(s.description || s.uuid);
                return name + ' (' + plain(reasons[s.reason] || s.reason) + (s.detail ? ': ' + plain(s.detail) : '') + ')';
            }));
            line('#ms-ex-skipped', "{{ lang._('Exclusions not given to Apache:') }}", $.map(data.ex_skipped || [], function (s) {
                const name = plain(s.description || '') || (s.names && s.names.length ? plain(s.names[0]) : plain(s.uuid));
                return name + ' (' + plain(ex_reasons[s.reason] || s.reason) + ')';
            }));
            const last = data.last;
            if (data.enabled && last && last.status === 'failed' && data.state !== 'failed') {
                $('#ms-error').text(failure(last) + ' (' + when(last.at) + ')').show();
            } else {
                $('#ms-error').hide().text('');
            }
            crs_line(data);
            incidents_line();
        }

        function empty_line(target, empty, text) {
            $(target).text(plain(text)).toggle(!!empty);
        }

        /* The line under an empty grid, from the grid's own loads, so it follows an add and a delete too; not
           after a search that found nothing, and not where the answer is no list of rows. */
        function empty_by_grid(target, text) {
            let phrase = '';
            return {
                requestHandler: function (request) {
                    phrase = request && request.searchPhrase ? String(request.searchPhrase) : '';
                    return request;
                },
                responseHandler: function (response) {
                    const rows = response && Array.isArray(response.rows) ? response.rows : null;
                    empty_line(target, !phrase && rows !== null && !rows.length, text);
                    return response;
                }
            };
        }

        /* The Incidents grid's empty line: the Web Application Firewall off first, then that nothing was found
           yet. From the grid's own loads and the status, so not while the status is unread. */
        let incidents_empty = false;

        function incidents_line() {
            const known = !!(current && current.state && current.state !== 'unreadable');
            empty_line('#ms-incidents-empty', incidents_empty && known, known && !current.enabled ?
                "{{ lang._('The Web Application Firewall is off: turn it on in Settings.') }}" :
                "{{ lang._('Nothing found yet: a request a rule matches or refuses, and one a site answers with an error, shows here.') }}");
        }

        /* the line followed, and what its daily check last found */
        function follow_line(data) {
            const follow = data ? data.crs_follow : null;
            if (!follow) {
                $('#ms-crs-follow').hide().text('');
                return;
            }
            let text = follow.auto ? plain("{{ lang._('Each day, the newest signed release of the line is installed and applied while the Web Application Firewall is on.') }}") :
                plain("{{ lang._('The line is not followed by itself: only Install takes a new release.') }}");
            const last = follow.last;
            if (last && last.at) {
                const found = followed[last.status];
                let said = found !== undefined ? plain(found).replace('%s', plain(last.version || '')) :
                    crs_failure(last);
                text += ' ' + plain("{{ lang._('Last checked %s:') }}").replace('%s', when(last.at)) + ' ' +
                    said.replace(/\.$/, '') + '.';
            }
            $('#ms-crs-follow').text(text).show();
        }

        /* Settings' Core Rule Set line, and its button: Install, or Install again for a newer release */
        function crs_line(data) {
            const crs = data ? data.crs : null;
            follow_line(data);
            if (!crs) {
                $('#ms-crs-line').text(plain("{{ lang._('Not installed. Install takes the newest release of the line chosen above, as this project republished it signed once its own signature was checked.') }}"));
                $('#ms-crs-label').text(plain("{{ lang._('Install') }}"));
                return;
            }
            $('#ms-crs-line').text(plain("{{ lang._('Version %s, %s rule files, installed %s.') }}")
                .replace('%s', plain(crs.version)).replace('%s', count(crs.rules)).replace('%s', when(crs.installed_at)) + ' ' +
                (crs.source === 'release' ? plain("{{ lang._('A signed release, its signature checked with %s.') }}").replace('%s', plain(crs.signed_with)) :
                    plain("{{ lang._('Installed by hand from an archive: its signature was checked where it was fetched, not here.') }}")));
            $('#ms-crs-label').text(plain("{{ lang._('Install again') }}"));
        }

        function refresh() {
            ajaxGet('/api/modsecurity/service/status', {}, function (data) {
                draw(data);
                $('#grid-sites').bootgrid('reload');
                $('#grid-exclusions').bootgrid('reload');
            });
        }

        /* what an Apply did, under the button that asked for it; a call that failed gives the request itself in
           place of an answer (ajaxCall), which has a number for its status and no word of why */
        function said(data) {
            if (!data || data.status === undefined) {
                return [false, plain("{{ lang._('No answer could be read.') }}")];
            }
            if (data.status !== 'ok') {
                return [false, failure(data) || plain(data.message) || plain("{{ lang._('No answer could be read.') }}")];
            }
            if (data.state === 'off') {
                return [true, plain("{{ lang._('Applied: the Web Application Firewall is off.') }}")];
            }
            if (data.state === 'nosite') {
                return [true, plain("{{ lang._('Applied: no site can be published, so Apache is stopped.') }}")];
            }
            return [true, plain("{{ lang._('Applied. Sites published: %s.') }}").replace('%s', count(data.sites)) +
                (data.exclusions ? ' ' + plain("{{ lang._('Exclusions in force: %s.') }}").replace('%s', count(data.exclusions)) : '')];
        }

        function apply($button, $progress, $result, save) {
            $button.prop('disabled', true);
            $progress.addClass('fa fa-spinner fa-pulse');
            const done = function () {
                $progress.removeClass('fa fa-spinner fa-pulse');
                $button.prop('disabled', false);
            };
            const show = function (result) {
                $result.attr('class', result[0] ? 'text-muted' : 'text-danger').text(result[1]).show();
            };
            const go = function () {
                ajaxCall('/api/modsecurity/service/reconfigure', {}, function (data) {
                    done();
                    show(said(data));
                    if (data && data.current) {
                        draw(data.current);
                    }
                    $('#grid-sites').bootgrid('reload');
                    $('#grid-exclusions').bootgrid('reload');
                });
            };
            if (save) {
                /* not saved: OPNsense's own dialog says what a field refused; a save that failed is said here */
                saveFormToEndpoint('/api/modsecurity/settings/set', 'frm_general', go, false, function (data) {
                    done();
                    if (data && data.validations) {
                        $result.hide().text('');
                    } else {
                        show(said(data));
                    }
                });
            } else {
                go();
            }
        }

        /* The grid's rows are built by the API controller; the API escapes what it returns, so nothing here
           escapes it again. */
        $('#grid-sites').UIBootgrid({
            search: '/api/modsecurity/settings/search_sites',
            get: '/api/modsecurity/settings/get_site/',
            set: '/api/modsecurity/settings/set_site/',
            add: '/api/modsecurity/settings/add_site/',
            del: '/api/modsecurity/settings/del_site/',
            toggle: '/api/modsecurity/settings/toggle_site/',
            options: Object.assign(empty_by_grid('#ms-sites-empty', "{{ lang._('No site yet: add one with the + button, then Apply.') }}"), {
                responsive: true,
                formatters: {
                    hostnames: function (column, row) {
                        return '<span dir="ltr">' + String(row.hostnames || '').split(',').join(', ') + '</span>';
                    },
                    backend: function (column, row) {
                        return '<span dir="ltr">' + row.backend + '</span>';
                    },
                    certificate: function (column, row) {
                        return row.certificate ? 'HTTPS <span class="text-muted">' + row.certificate + '</span>' :
                            '<span class="text-muted">' + "{{ lang._('plain HTTP') }}" + '</span>';
                    }
                }
            })
        });

        /* The Exclusions tab: rules taken away for a site, as OPNsense's own grids are edited. */
        const kinds = {
            'args': "{{ lang._('parameter') }}",
            'cookie': "{{ lang._('cookie') }}",
            'header': "{{ lang._('request header') }}"
        };
        $('#grid-exclusions').UIBootgrid({
            search: '/api/modsecurity/settings/search_exclusions',
            get: '/api/modsecurity/settings/get_exclusion/',
            set: '/api/modsecurity/settings/set_exclusion/',
            add: '/api/modsecurity/settings/add_exclusion/',
            del: '/api/modsecurity/settings/del_exclusion/',
            toggle: '/api/modsecurity/settings/toggle_exclusion/',
            options: Object.assign(empty_by_grid('#ms-exclusions-empty', "{{ lang._('No exclusion yet: add one with the + button, or with Exclude on the Incidents tab, then Apply.') }}"), {
                responsive: true,
                formatters: {
                    ltr: function (column, row) {
                        return row[column.id] ? '<span dir="ltr">' + String(row[column.id]).split(',').join(', ') + '</span>' :
                            '<span class="text-muted">' + "{{ lang._('every request') }}" + '</span>';
                    },
                    target: function (column, row) {
                        return row.target ? (kinds[row.target_type] || row.target_type) + ' <span dir="ltr">' + row.target + '</span>' :
                            '<span class="text-muted">' + "{{ lang._('the whole request') }}" + '</span>';
                    }
                }
            })
        });

        /*
         * The Incidents tab: what the rules found, newest first, from the audit log - read only. A row's Exclude
         * makes the narrowest exclusion it can - its site, its rules, its path, and the one parameter, cookie or
         * header every finding was in - disabled, to be read and turned on in Exclusions.
         */
        const actions = {
            'blocked': ['text-danger', "{{ lang._('blocked') }}"],
            'detected': ['text-warning', "{{ lang._('detected') }}"],
            'logged': ['text-muted', "{{ lang._('logged for its status') }}"]
        };
        const incident_rows = {};
        let incidents_phrase = '';
        $('#grid-incidents').UIBootgrid({
            search: '/api/modsecurity/service/search_incidents',
            options: {
                selection: false,
                responsive: true,
                requestHandler: function (request) {
                    incidents_phrase = request && request.searchPhrase ? String(request.searchPhrase) : '';
                    return request;
                },
                responseHandler: function (response) {
                    const rows = response && Array.isArray(response.rows) ? response.rows : null;
                    incidents_empty = !incidents_phrase && rows !== null && !rows.length;
                    incidents_line();
                    return response;
                },
                formatters: {
                    time: function (column, row) {
                        return when(row.time);
                    },
                    site: function (column, row) {
                        return row.site_name ? '<span dir="ltr">' + row.site_name + '</span>' :
                            '<span class="text-muted">' + "{{ lang._('no site') }}" + '</span> <span dir="ltr">' + row.host + '</span>';
                    },
                    request: function (column, row) {
                        return '<span dir="ltr"><code>' + row.method + '</code> ' + row.path + '</span>';
                    },
                    action: function (column, row) {
                        const a = actions[row.action] || ['', row.action];
                        return '<span class="' + a[0] + '">' + a[1] + '</span>' + (row.score !== null && row.score !== undefined ?
                            ' <span class="text-muted">' + plain("{{ lang._('score %s') }}").replace('%s', String(row.score)) + '</span>' : '');
                    },
                    rules: function (column, row) {
                        return row.rules ? '<span dir="ltr" title="' + esc(plain(row.messages)).replace(/"/g, '&quot;') + '">' +
                            row.rules + '</span>' : '-';
                    },
                    exclude: function (column, row) {
                        const key = String(row.id).replace(/[^A-Za-z0-9@_-]/g, '');
                        incident_rows[key] = row;
                        return row.site && row.rules ? '<button type="button" class="btn btn-xs btn-default ms-exclude" data-row="' +
                            key + '" title="' + "{{ lang._('Exclude these rules for this site') }}" +
                            '"><span class="fa fa-fw fa-filter"></span></button>' : '';
                    }
                }
            }
        });
        $('#grid-incidents').on('click', '.ms-exclude', function () {
            const row = incident_rows[$(this).data('row')];
            if (!row) {
                return;
            }
            const item = {'enabled': '0', 'site': plain(row.site), 'rules': plain(row.rules).split(', ').join(','),
                'path': plain(row.exclude_path), 'target_type': plain(row.target_type) || 'args', 'target': plain(row.target),
                'description': plain("{{ lang._('From an incident of %s') }}").replace('%s', when(row.time))};
            ajaxCall('/api/modsecurity/settings/add_exclusion', {'exclusion': item}, function (data) {
                const good = data && data.result === 'saved';
                $('#ms-incidents-result').attr('class', good ? 'text-muted' : 'text-danger').text(good ?
                    plain("{{ lang._('An exclusion was added, not enabled yet: read it in Exclusions, enable it, then Apply.') }}") :
                    plain("{{ lang._('The exclusion could not be added:') }}") + ' ' + plain(JSON.stringify((data && data.validations) || {}))).show();
                $('#grid-exclusions').bootgrid('reload');
            });
        });
        $('#incidentsRefreshAct').click(function () {
            $('#grid-incidents').bootgrid('reload');
        });

        $('#refreshAct').click(function () {
            refresh();
        });

        mapDataToFormUI({'frm_general': '/api/modsecurity/settings/get'}).done(function () {
            $('.selectpicker').selectpicker('refresh');
        });
        $('#applyAct').click(function () {
            apply($(this), $('#frm_general_progress'), $('#ms-result'), true);
        });
        $('#applySitesAct').click(function () {
            apply($(this), $('#ms-sites-progress'), $('#ms-sites-result'), false);
        });
        $('#applyExclusionsAct').click(function () {
            apply($(this), $('#ms-exclusions-progress'), $('#ms-exclusions-result'), false);
        });
        $('#crsInstallAct').click(function () {
            const $button = $(this).prop('disabled', true);
            $('#ms-crs-progress').addClass('fa fa-spinner fa-pulse');
            ajaxCall('/api/modsecurity/service/crsinstall', {}, function (data) {
                $('#ms-crs-progress').removeClass('fa fa-spinner fa-pulse');
                $button.prop('disabled', false);
                let text = plain("{{ lang._('No answer could be read.') }}");
                let good = false;
                if (data && data.status === 'installed') {
                    good = true;
                    text = plain("{{ lang._('The Core Rule Set %s is installed.') }}").replace('%s', plain(data.version));
                    if (data.apply) {
                        const applied = said(data.apply);
                        good = applied[0];
                        text += ' ' + applied[1];
                    }
                } else if (data && data.status === 'current') {
                    good = true;
                    text = plain("{{ lang._('The Core Rule Set %s is the newest of its line, and installed.') }}").replace('%s', plain(data.version));
                } else if (data && (data.code || data.message)) {
                    text = crs_failure(data);
                }
                $('#ms-crs-result').attr('class', good ? 'text-muted' : 'text-danger').text(text).show();
                if (data && data.current) {
                    draw(data.current);
                }
            });
        });

        cards_wait('#ms-cards', ["{{ lang._('Service') }}", "{{ lang._('Sites') }}", "{{ lang._('Core Rule Set') }}",
            "{{ lang._('Listening') }}"]);
        refresh();
        full_help();
        keep_tab();
    });
</script>

<div class="xgs-cards xgs-top" id="ms-cards"></div>
<div class="text-muted clearfix ms-lines">
    <button id="refreshAct" class="btn btn-default btn-xs pull-right" type="button" title="{{ lang._('Refresh') }}"><i class="fa fa-fw fa-refresh"></i></button>
    <div id="ms-gui" class="text-danger" style="display: none;"></div>
    <div id="ms-skipped" class="text-warning" style="display: none;"></div>
    <div id="ms-ex-skipped" class="text-warning" style="display: none;"></div>
    <div id="ms-error" class="text-warning" style="display: none;"></div>
</div>

<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" href="#sites">{{ lang._('Sites') }}</a></li>
    <li><a data-toggle="tab" href="#exclusions">{{ lang._('Exclusions') }}</a></li>
    <li><a data-toggle="tab" href="#incidents">{{ lang._('Incidents') }}</a></li>
    <li><a data-toggle="tab" href="#settings">{{ lang._('Settings') }}</a></li>
</ul>

<div class="tab-content content-box">
    <div id="sites" class="tab-pane active">
        <div class="ui-bar clearfix">
            <span class="pull-right">
                <span><i class="fa fa-info-circle fa-sm fa-fw text-primary"></i> <small>{{ lang._('full help') }}</small> <a href="#"><i class="fa fa-toggle-off fa-fw text-danger" id="show_all_help_sites"></i></a></span>
            </span>
            <span class="text-muted">{{ lang._('The sites published here, each request inspected before it reaches the backend.') }}</span>
        </div>
        <div class="hidden text-muted ui-note" data-for="help_for_sites">{{ lang._('Each site is published here: its requests end on this firewall, ModSecurity inspects them with the OWASP Core Rule Set, and Apache passes them on to the site\'s backend. A site reached through a port forward instead never meets these rules.') }}</div>
        <div id="ms-firewall" style="display: none;"><div class="hidden text-muted ui-note" data-for="help_for_sites">{{ lang._('A site reached from another network needs a rule on that interface passing its port to This Firewall (Firewall: Rules): none is made here.') }}</div></div>
        <table id="grid-sites" class="table table-condensed table-hover table-striped" data-editDialog="DialogSite">
            <thead>
                <tr>
                    <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="enabled" data-width="6em" data-type="boolean" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                    <th data-column-id="hostnames" data-type="string" data-formatter="hostnames">{{ lang._('Host names') }}</th>
                    <th data-column-id="backend" data-type="string" data-formatter="backend">{{ lang._('Backend') }}</th>
                    <th data-column-id="certificate" data-type="string" data-formatter="certificate" data-visible="false">{{ lang._('Certificate') }}</th>
                    <th data-column-id="mode" data-type="string">{{ lang._('Mode') }}</th>
                    <th data-column-id="paranoia" data-width="7em" data-type="string" data-visible="false">{{ lang._('Paranoia level') }}</th>
                    <th data-column-id="description" data-type="string">{{ lang._('Description') }}</th>
                    <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
                <tr>
                    <td></td>
                    <td>
                        <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-plus fa-fw"></span></button>
                        <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-trash-o fa-fw"></span></button>
                    </td>
                </tr>
            </tfoot>
        </table>
        <div id="ms-sites-empty" class="text-muted ui-note" style="display: none;"></div>
        <div class="hidden text-muted ui-note" data-for="help_for_sites">
            {{ lang._('A new site is in Detection only: what the rules find is logged and the request passes. Blocking refuses an attack with 403. Changes here are put into use with Apply.') }}
        </div>
        <div class="ms-foot">
            <button id="applySitesAct" class="btn btn-primary" type="button"><b>{{ lang._('Apply') }}</b> <i id="ms-sites-progress"></i></button>
            <div id="ms-sites-result" style="display: none; padding-top: 10px;"></div>
        </div>
    </div>
    <div id="exclusions" class="tab-pane">
        <div class="ui-bar clearfix">
            <span class="pull-right">
                <span><i class="fa fa-info-circle fa-sm fa-fw text-primary"></i> <small>{{ lang._('full help') }}</small> <a href="#"><i class="fa fa-toggle-off fa-fw text-danger" id="show_all_help_exclusions"></i></a></span>
            </span>
            <span class="text-muted">{{ lang._('Rules of the Core Rule Set taken away from a site where they refuse what it needs.') }}</span>
        </div>
        <div class="hidden text-muted ui-note" data-for="help_for_exclusions">
            {{ lang._('An exclusion takes rules of the Core Rule Set away from one site\'s requests where they refuse what the site needs: the narrowest is best - under a path, for one parameter. The Incidents tab makes one from what the rules found. Changes here are put into use with Apply.') }}
        </div>
        <table id="grid-exclusions" class="table table-condensed table-hover table-striped" data-editDialog="DialogExclusion">
            <thead>
                <tr>
                    <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="enabled" data-width="6em" data-type="boolean" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                    <th data-column-id="site" data-type="string">{{ lang._('Site') }}</th>
                    <th data-column-id="rules" data-type="string" data-formatter="ltr">{{ lang._('Rule ids') }}</th>
                    <th data-column-id="path" data-type="string" data-formatter="ltr">{{ lang._('Only under the path') }}</th>
                    <th data-column-id="target" data-type="string" data-formatter="target">{{ lang._('Only for') }}</th>
                    <th data-column-id="description" data-type="string" data-visible="false">{{ lang._('Description') }}</th>
                    <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
                <tr>
                    <td></td>
                    <td>
                        <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-plus fa-fw"></span></button>
                        <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-trash-o fa-fw"></span></button>
                    </td>
                </tr>
            </tfoot>
        </table>
        <div id="ms-exclusions-empty" class="text-muted ui-note" style="display: none;"></div>
        <div class="ms-foot">
            <button id="applyExclusionsAct" class="btn btn-primary" type="button"><b>{{ lang._('Apply') }}</b> <i id="ms-exclusions-progress"></i></button>
            <div id="ms-exclusions-result" style="display: none; padding-top: 10px;"></div>
        </div>
    </div>
    <div id="incidents" class="tab-pane">
        <div class="ui-bar clearfix">
            <span class="pull-right">
                <button id="incidentsRefreshAct" class="btn btn-default btn-xs" type="button" title="{{ lang._('Refresh') }}"><i class="fa fa-fw fa-refresh"></i></button>
                <span><i class="fa fa-info-circle fa-sm fa-fw text-primary"></i> <small>{{ lang._('full help') }}</small> <a href="#"><i class="fa fa-toggle-off fa-fw text-danger" id="show_all_help_incidents"></i></a></span>
            </span>
            <span class="text-muted">{{ lang._('What the rules found, the newest first.') }}</span>
        </div>
        <div class="hidden text-muted ui-note" data-for="help_for_incidents">
            {{ lang._('What the rules found, newest first: the requests ModSecurity refused, those a rule matched and that passed - in Detection only, or below the anomaly score that blocks - and those a site answered with an error. The newest 1,000, from the audit log\'s days. Only the path of a request is shown, never its query, its headers or what a rule matched in it.') }}
        </div>
        <table id="grid-incidents" class="table table-condensed table-hover table-striped">
            <thead>
                <tr>
                    <th data-column-id="id" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="time" data-width="11em" data-type="string" data-formatter="time">{{ lang._('Time') }}</th>
                    <th data-column-id="site_name" data-type="string" data-formatter="site">{{ lang._('Site') }}</th>
                    <th data-column-id="client" data-width="10em" data-type="string">{{ lang._('Client') }}</th>
                    <th data-column-id="path" data-type="string" data-formatter="request">{{ lang._('Request') }}</th>
                    <th data-column-id="status" data-width="5em" data-type="string" data-visible="false">{{ lang._('Status') }}</th>
                    <th data-column-id="action" data-width="10em" data-type="string" data-formatter="action">{{ lang._('Action') }}</th>
                    <th data-column-id="rules" data-type="string" data-formatter="rules">{{ lang._('Rule ids') }}</th>
                    <th data-column-id="messages" data-type="string" data-visible="false">{{ lang._('Rules') }}</th>
                    <th data-column-id="exclude" data-width="5em" data-formatter="exclude" data-sortable="false">{{ lang._('Exclude') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
        </table>
        <div id="ms-incidents-empty" class="text-muted ui-note" style="display: none;"></div>
        <div class="ms-foot"><div id="ms-incidents-result" style="display: none;"></div></div>
    </div>
    <div id="settings" class="tab-pane">
        {{ partial("layout_partials/base_form", ['fields': generalForm, 'id': 'frm_general', 'apply_btn_id': 'applyAct']) }}
        <div style="padding: 0 15px 15px;"><div id="ms-result" style="display: none;"></div></div>
        <div class="ms-crs">
            <div class="xgs-head">{{ lang._('Core Rule Set') }}</div>
            <div id="ms-crs-line" class="text-muted"></div>
            <div id="ms-crs-follow" class="text-muted" style="display: none;"></div>
            <div>
                <button id="crsInstallAct" class="btn btn-default" type="button"><b id="ms-crs-label">{{ lang._('Install') }}</b> <i id="ms-crs-progress"></i></button>
            </div>
            <div id="ms-crs-result" style="display: none;"></div>
        </div>
    </div>
</div>

{{ partial("layout_partials/base_dialog", ['fields': formDialogSite, 'id': 'DialogSite', 'label': lang._('Edit site')]) }}
{{ partial("layout_partials/base_dialog", ['fields': formDialogExclusion, 'id': 'DialogExclusion', 'label': lang._('Edit exclusion')]) }}
{{ partial("OPNsense/ModSecurity/credit") }}
