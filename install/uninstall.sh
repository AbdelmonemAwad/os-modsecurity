#!/bin/sh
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
# Remove the Web Application Firewall plugin: its Apache stopped, its files, its place in the menu and
# among the services, the page as PHP compiled it, and everything it wrote - Apache's configuration and
# the sites' certificates exported for it, the Core Rule Set installed, its logs, what it last did. It
# changes nothing on the firewall but what it laid down: no rule, no table, no interface, the web GUI as
# it was. Kept: the settings in config.xml, and OPNsense's packages apache24 and ap24-mod_security unless
# install/install.sh installed them and no other package needs them - then they go too, as os-appcontrol's
# ndpi does, and with them those pkg brought along for them (apr, gdbm, yajl) where nothing else needs them
# and no one installed them by name since.

# which of the two packages install/install.sh installed, read before its folder goes
OURS=
[ -f /usr/local/share/os-modsecurity/packages-installed ] && OURS=$(cat /usr/local/share/os-modsecurity/packages-installed)
# and what pkg brought with them then
BROUGHT=
[ -f /usr/local/share/os-modsecurity/packages-brought ] && BROUGHT=$(cat /usr/local/share/os-modsecurity/packages-brought)

# Apache first, while the rc script that stops it is there
/usr/local/etc/rc.d/modsecurity onestop > /dev/null 2>&1 || true
# an Apache of this plugin the rc script did not find; the brackets keep the pattern from matching a
# shell that carries this text, and the package's own apache24 runs another configuration
/bin/pkill -f 'httpd -f /usr/local/etc/[o]s-modsecurity/' 2> /dev/null || true

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# The self-check (selfcheck.py): a run still going stopped, and its hooks, its hourly look and its line in
# OPNsense's status removed by their own names. The bracket keeps the pattern from matching a shell that
# carries this text.
/bin/pkill -f '/usr/local/opnsense/scripts/[m]odsecurity/selfcheck' 2> /dev/null || true
rm -f /usr/local/etc/rc.syshook.d/start/50-modsecurity-selfcheck \
    /usr/local/etc/rc.syshook.d/update/50-modsecurity-selfcheck \
    /usr/local/etc/cron.d/modsecurity-selfcheck \
    /usr/local/opnsense/mvc/app/library/OPNsense/System/Status/ModSecuritySelfCheckStatus.php
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/modsecurity.pkgsave \
    /usr/local/etc/cron.d/modsecurity-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-modsecurity-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-modsecurity-selfcheck.pkgsave
# selfcheck: end

# the hook, the rc script, the cron entry and the actions, then everything else src/ lays down
rm -f /usr/local/etc/inc/plugins.inc.d/modsecurity.inc
rm -f /usr/local/etc/rc.d/modsecurity
rm -f /usr/local/etc/cron.d/modsecurity
rm -f /usr/local/opnsense/service/conf/actions.d/actions_modsecurity.conf
rm -rf /usr/local/opnsense/service/templates/OPNsense/ModSecurity
rm -rf /usr/local/opnsense/scripts/modsecurity
# the menu file place-menu.sh wrote, which is not one of src/'s files
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/ModSecurity/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/ModSecurity/Menu 2>/dev/null || true
rm -rf /usr/local/opnsense/mvc/app/models/OPNsense/ModSecurity
rm -rf /usr/local/opnsense/mvc/app/controllers/OPNsense/ModSecurity
rm -rf /usr/local/opnsense/mvc/app/views/OPNsense/ModSecurity
rm -rf /usr/local/opnsense/mvc/app/library/OPNsense/ModSecurity
rm -rf /usr/local/share/os-modsecurity
# what it wrote: Apache's configuration, the certificates, the Core Rule Set; its logs; ModSecurity's work
# files; what it last did; Apache's runtime files and pid file
rm -rf /usr/local/etc/os-modsecurity
rm -rf /var/log/modsecurity
rm -rf /var/tmp/os-modsecurity
rm -rf /var/db/os-modsecurity
rm -rf /var/run/modsecurity
rm -f /var/run/modsecurity.pid
service configd restart > /dev/null
# PHP keeps them in its own temporary directory on 26.7 (/var/lib/php/tmp); /tmp is where they were.
# And the page as PHP compiled it.
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
    /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json
find /var/lib/php/cache -maxdepth 1 -iname '*_views_opnsense_modsecurity_*' -delete 2> /dev/null || true

# the packages install/install.sh installed, ModSecurity's module before the Apache it needs, each only
# when no other package needs it
KEPT=
# (a package already gone is neither; a query pkg could not answer keeps it, as pkg delete would take
# every package needing it along)
for p in ap24-mod_security apache24; do
    pkg info -e "$p" > /dev/null 2>&1 || continue
    case " ${OURS} " in
    *" $p "*)
        if NEEDS=$(pkg query '%rn' "$p" 2> /dev/null) && [ -z "${NEEDS}" ] && pkg delete -y "$p" > /dev/null 2>&1; then
            echo "The package $p, which install/install.sh installed, removed."
        else
            KEPT="${KEPT} $p"
        fi
        ;;
    *) KEPT="${KEPT} $p" ;;
    esac
done
# then what came with them, each once nothing needs it any more: a package pkg still holds as brought
# along (automatic), never one installed by name since; again while one goes, as one can need another
# (gdbm by apr)
GONE=1
while [ -n "${BROUGHT}" ] && [ "${GONE}" = 1 ]; do
    GONE=0
    LEFT=
    for p in ${BROUGHT}; do
        pkg info -e "$p" > /dev/null 2>&1 || continue
        if AUTO=$(pkg query '%a' "$p" 2> /dev/null) && [ "${AUTO}" = 1 ] && \
            NEEDS=$(pkg query '%rn' "$p" 2> /dev/null) && [ -z "${NEEDS}" ] && pkg delete -y "$p" > /dev/null 2>&1; then
            echo "The package $p, which came with them, removed."
            GONE=1
        else
            LEFT="${LEFT} $p"
        fi
    done
    BROUGHT=${LEFT}
done
if [ -n "${KEPT}" ]; then
    echo "Web Application Firewall removed; its settings stay in config.xml, and these packages stay installed:${KEPT}"
else
    echo "Web Application Firewall removed; its settings stay in config.xml"
fi
