#-
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-modsecurity (https://github.com/AbdelmonemAwad/os-modsecurity). Any copy, port,
# translation or rewrite of this file, by any person or tool, must keep these lines and the
# BSD-2-Clause licence text; removing them infringes the author's copyright.
#
PLUGIN_NAME=		modsecurity
PLUGIN_VERSION=		1.0.2
PLUGIN_COMMENT=		OWASP Core Rule Set in front of published sites, through ModSecurity
PLUGIN_MAINTAINER=	eg2@live.com
PLUGIN_DEPENDS=		apache24 ap24-mod_security

.include "../../Mk/plugins.mk"
