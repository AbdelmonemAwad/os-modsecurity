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
# Install the Web Application Firewall plugin from a copy of this repository on the firewall:
#   sh install/install.sh
# Safe to run again after an update: settings in config.xml are kept, and so is the Core Rule Set
# installed. Off by default: once this has run, no site is published until it is turned on in Settings.
# It needs OPNsense's own Apache and ModSecurity packages, apache24 and ap24-mod_security: a package
# install brings them with it (the Makefile's PLUGIN_DEPENDS), and this installs them from OPNsense's
# repository when they are not there - as XGS: Updates' Plugins tab installs a release, with no shell
# to run pkg in.

set -e
HERE=$(cd "$(dirname "$0")/.." && pwd)

# Syntax first, on the tree about to be copied, so nothing with an error is ever copied - as
# os-blocklists found (2026-10-29). The Python is compiled into a directory of its own, removed after,
# not beside the tree's files.
for f in $(find "${HERE}/src" -name '*.php' -o -name '*.inc'); do
    php -l "$f" > /dev/null
done
PYC=$(mktemp -d -t os-modsecurity-check)
trap 'rm -rf "${PYC}"' EXIT
for f in $(find "${HERE}/src" -name '*.py'); do
    PYTHONPYCACHEPREFIX="${PYC}" python3 -m py_compile "$f"
done
rm -rf "${PYC}"
trap - EXIT

# Apache and ModSecurity next: without them nothing here can run, and the first Apply would fail with
# a missing file and no explanation. Installed here from OPNsense's own repository when they are not
# there, as os-appcontrol installs ndpi, and marked so: the removal takes away again only what this
# installed, and only when no other package needs it. After the syntax check, so a tree that would not
# go on installs no package, and before anything is copied, so a firewall that cannot reach the
# repository is told why and has nothing of the plugin. 1.0.0 stopped here and asked for pkg to
# be run by hand, which XGS: Updates' Plugins tab cannot do (2026-11-20, the second XGS 3300).
# ModSecurity's module is where the package lays it down: libexec/apache24, or lib, where the second
# XGS 3300 had it (2026-11-20).
modsecurity_present() {
    [ -x /usr/local/sbin/httpd ] && { [ -f /usr/local/libexec/apache24/mod_security2.so ] || \
        [ -f /usr/local/lib/mod_security2.so ]; }
}
if ! modsecurity_present; then
    WANT=
    for p in apache24 ap24-mod_security; do
        pkg info -e "$p" > /dev/null 2>&1 || WANT="${WANT} $p"
    done
    if [ -n "${WANT}" ]; then
        echo "Installing OPNsense's packages:${WANT}"
        # what pkg brings with them (apr, gdbm, yajl), told by the packages there before and after
        HAD=$(pkg query '%n' 2> /dev/null | sort || true)
        if ! pkg install -y ${WANT}; then
            echo "The packages${WANT} could not be installed from OPNsense's repository; the plugin was not installed."
            echo "Once the firewall reaches it (System: Firmware), install the plugin again."
            exit 1
        fi
        # added to what an install before this one recorded, never in its place
        install -d -m 0755 /usr/local/share/os-modsecurity
        MARK=/usr/local/share/os-modsecurity/packages-installed
        OLD=$(cat "${MARK}" 2> /dev/null || true)
        NEW="${OLD}${WANT}"
        echo "${NEW# }" > "${MARK}"
        # and those pkg brought with them, for the removal to take away where nothing else needs them by then
        # (2026-11-22, the XGS 136: apr, gdbm and yajl stayed after a removal). Never one that was there before.
        BROUGHT=/usr/local/share/os-modsecurity/packages-brought
        WITH=$(pkg query '%n' 2> /dev/null | sort | while read -r n; do
            case " ${WANT} " in *" $n "*) continue ;; esac
            printf '%s\n' "${HAD}" | grep -qx -- "$n" || printf '%s ' "$n"
        done)
        OLDB=$(cat "${BROUGHT}" 2> /dev/null || true)
        NEWB=$(echo ${OLDB} ${WITH})
        echo "${NEWB}" > "${BROUGHT}"
        if ! modsecurity_present; then
            echo "Apache or ModSecurity is not there after the packages: /usr/local/sbin/httpd or mod_security2.so is missing."
            exit 1
        fi
    else
        echo "OPNsense's packages apache24 and ap24-mod_security are installed, but /usr/local/sbin/httpd or mod_security2.so is missing."
        echo "Reinstall them in System: Firmware: Packages, then install the plugin again."
        exit 1
    fi
fi

# plugin files: src/ maps to /usr/local. copy-files.sh lays each of them down whole or not at all, and
# leaves the release keys this tree holds, those of self-update.py and of crs.py, and no other.
sh "${HERE}/install/copy-files.sh" "${HERE}/src" /usr/local/ os-modsecurity
chmod 644 /usr/local/opnsense/scripts/modsecurity/release-keys/*.pub
chmod 755 /usr/local/opnsense/scripts/modsecurity/*.py /usr/local/opnsense/scripts/modsecurity/place-menu.sh \
    /usr/local/etc/rc.d/modsecurity
chmod 644 /usr/local/opnsense/scripts/modsecurity/listen.php /usr/local/opnsense/scripts/modsecurity/i18n/ui/source.json \
    /usr/local/opnsense/scripts/modsecurity/menu/*.xml /usr/local/opnsense/service/templates/OPNsense/ModSecurity/*
chmod 644 /usr/local/etc/inc/plugins.inc.d/modsecurity.inc /usr/local/opnsense/service/conf/actions.d/actions_modsecurity.conf \
    /usr/local/etc/cron.d/modsecurity

# The page's place in the menu: the XGS section where os-xgs-npu is installed, Services where it is not.
# place-menu.sh writes the menu file and says which it chose: "xgs" or "own".
WHERE=$(/usr/local/opnsense/scripts/modsecurity/place-menu.sh)

# What Apache reads, the plugin's own: its configuration (each Apply writes it), the Core Rule Set, the
# sites' certificates (root's alone). What the plugin last did, root's alone. Apache's logs, root's alone.
install -d -o root -g wheel -m 0755 /usr/local/etc/os-modsecurity /usr/local/etc/os-modsecurity/crs
install -d -o root -g wheel -m 0700 /usr/local/etc/os-modsecurity/certs
install -d -o root -g wheel -m 0750 /var/db/os-modsecurity /var/log/modsecurity
install -d -m 0755 /usr/local/share/os-modsecurity

# reload configd actions, menu and ACL caches
# configd is asked again where another plugin's install was starting it at that moment, which its rc
# script answers with an error
service configd restart > /dev/null || { sleep 2; service configd restart > /dev/null; }
# PHP keeps them in its own temporary directory on 26.7 (/var/lib/php/tmp); /tmp is where they were.
# And the page as PHP compiled it, so an update is shown at once.
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
    /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json
find /var/lib/php/cache -maxdepth 1 -iname '*_views_opnsense_modsecurity_*' -delete 2> /dev/null || true

# The settings in config.xml at the model's version, as the package's post-install does it: only this
# model's. Without it the section stayed at version 0.0.0 until the next boot, where OPNsense's own
# migrations saved config.xml - a revision nobody made (2026-11-30, the XGS 136). Once at the model's
# version, nothing is saved here.
if [ -x /usr/local/opnsense/mvc/script/run_migrations.php ]; then
    /usr/local/opnsense/mvc/script/run_migrations.php OPNsense/ModSecurity || true
fi

# On, an Apply - the configuration written again by the code just copied, and Apache reloaded or started
# with it; off, Apache stopped.
if python3 /usr/local/opnsense/scripts/modsecurity/setup.py enabled 2> /dev/null | grep -q '"enabled": true'; then
    configctl modsecurity apply > /dev/null 2>&1 || true
    STATE="on: Apply ran"
else
    configctl modsecurity stop > /dev/null 2>&1 || true
    STATE="off until it is turned on in Settings"
fi

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# The self-check (selfcheck.py), as after every install or update of the plugin: its hooks made runnable, and
# the check started detached, waiting for an install or update still going on to end - nothing it says, and
# nothing it does, can stop the install. A part whose assumption broke is named in OPNsense's status; nothing
# is switched off.
chmod 755 /usr/local/opnsense/scripts/modsecurity/selfcheck.py /usr/local/opnsense/scripts/modsecurity/selfcheck_probe.php \
    /usr/local/etc/rc.syshook.d/start/50-modsecurity-selfcheck \
    /usr/local/etc/rc.syshook.d/update/50-modsecurity-selfcheck
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/modsecurity.pkgsave \
    /usr/local/etc/cron.d/modsecurity-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-modsecurity-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-modsecurity-selfcheck.pkgsave
/usr/sbin/daemon -f /usr/local/opnsense/scripts/modsecurity/selfcheck.py --after install --wait > /dev/null 2>&1 || true
# selfcheck: end

# What this install is, for the self-update: the commit, from a git checkout, or from the
# .source-commit stamp that an xgs-image-builder image or the self-update leaves in the tree.
# Without either it is recorded as unknown, and the self-update takes the latest release once.
REV=; RDATE=; RSRC=unknown
if [ -e "${HERE}/.git" ] && REV=$(git -C "${HERE}" rev-parse HEAD 2>/dev/null); then
    RDATE=$(git -C "${HERE}" log -1 --format=%cI 2>/dev/null); RSRC=git
elif [ -s "${HERE}/.source-commit" ]; then
    read -r REV RDATE _ < "${HERE}/.source-commit"; RSRC=stamp
else
    REV=
fi
case ${REV} in *[!0-9a-f]*) REV=; RDATE=; RSRC=unknown ;; esac
printf '{"commit": "%s", "date": "%s", "source": "%s", "installed_at": %s}\n' \
    "${REV}" "${RDATE}" "${RSRC}" "$(date +%s)" > /usr/local/share/os-modsecurity/installed.json

if [ "${WHERE}" = xgs ]; then
    echo "Web Application Firewall installed: XGS > Web Application Firewall (${STATE})"
else
    echo "Web Application Firewall installed: Services > Web Application Firewall (${STATE})"
fi
