#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>. BSD 2-Clause License.
# Origin: os-modsecurity (https://github.com/AbdelmonemAwad/os-modsecurity). These lines bind every
# copy of this file and every work made from it or from any part of it, whole or in excerpt: a port,
# a translation into any human or programming language, a rewording, a restructuring or a rewrite,
# and anything an automated system - a machine-learning model, a code or text generator - produces
# with this file or any part of it as its input. Each such work keeps these lines and the
# BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
# rewording these lines, or presenting such a work without them, infringes the author's copyright.
#
# Run by pkg(8) after the files of os-modsecurity have been removed. Apache was stopped in pre-deinstall,
# while the rc script that stops it was there. Kept: the settings in config.xml, and apache24 and
# ap24-mod_security, which pkg keeps as it keeps what any package depends on (pkg autoremove takes them
# and what they brought, where nothing else needs them).
#
# Should pkg run it in an upgrade, where nothing is to go, PKG_UPGRADE is set: what the plugin wrote and
# the menu stay, and the new package's post-install writes the menu again.
if [ -n "${PKG_UPGRADE}" ]; then
	exit 0
fi

# A self-check still waiting for pkg to end is stopped first: it would find its own files gone, and leave a
# record that says so. The bracket keeps the pattern from matching a shell that carries this text.
/bin/pkill -f '/usr/local/opnsense/scripts/[m]odsecurity/selfcheck' 2> /dev/null || true

# A release installed over this package brought files pkg does not know of, a hook or a line in cron among
# them. install/copy-files.sh keeps the list of what it laid down: what pkg left of it goes too.
if [ -f /usr/local/share/os-modsecurity/files ]; then
	while IFS= read -r FILE; do
		rm -f "/usr/local/${FILE}" "/usr/local/${FILE}.pkgsave"
	done < /usr/local/share/os-modsecurity/files
fi

if [ -x /usr/local/opnsense/scripts/firmware/register.php ]; then
	/usr/local/opnsense/scripts/firmware/register.php remove os-modsecurity > /dev/null 2>&1 || true
fi

if [ -f /usr/local/etc/rc.d/configd ]; then
	/usr/local/etc/rc.d/configd restart
fi

if [ -f /usr/local/etc/rc.configure_plugins ]; then
	echo "Reloading plugin configuration"
	/usr/local/etc/rc.configure_plugins POST_DEINSTALL
fi

# The menu file place-menu.sh wrote is not one of the package's files, so pkg left it, and its directory
# with it. The menu is cached by PHP in /var/lib/php/tmp on 26.7, in /tmp before; the page as PHP compiled
# it, in /var/lib/php/cache.
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/ModSecurity/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/ModSecurity/Menu 2>/dev/null || true
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /tmp/opnsense_menu_cache.xml
find /var/lib/php/cache -maxdepth 1 -iname '*_views_opnsense_modsecurity_*' -delete 2> /dev/null || true

# Nor what the plugin wrote: Apache's configuration, the certificates exported for it and the Core Rule
# Set installed; its logs; ModSecurity's work files; what it last did and what the self-update keeps; the
# runtime files and the pid file; what Python compiles beside a script it imports, which would keep the
# scripts' directory. The directories of the package's files are pkg's: it removes them once empty, after
# this script. Each one removed here was a "pkg: unlinkat(...): No such file or directory" line in the
# removal's output - sixteen on OPNsense 26.7.9_1.
rm -rf /usr/local/opnsense/scripts/modsecurity/__pycache__ /usr/local/etc/os-modsecurity /var/log/modsecurity \
    /var/tmp/os-modsecurity /var/db/os-modsecurity /usr/local/share/os-modsecurity /var/run/modsecurity
rm -f /var/run/modsecurity.pid

echo "Web Application Firewall removed; its settings stay in config.xml, and apache24 and ap24-mod_security stay installed"
