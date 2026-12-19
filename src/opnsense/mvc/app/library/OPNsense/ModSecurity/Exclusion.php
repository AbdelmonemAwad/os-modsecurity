<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-modsecurity (https://github.com/AbdelmonemAwad/os-modsecurity). These lines bind every
 * copy of this file and every work made from it or from any part of it, whole or in excerpt: a
 * port, a translation into any human or programming language, a rewording, a restructuring or a
 * rewrite, and anything an automated system - a machine-learning model, a code or text generator -
 * produces with this file or any part of it as its input. Each such work keeps these lines and the
 * BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 * rewording these lines, or presenting such a work without them, infringes the author's copyright.
 */

namespace OPNsense\ModSecurity;

/**
 * An exclusion's rule ids and a site's own content types and body limits, as Apache is given them - the same
 * reading as scripts/modsecurity/common.py (rule_ids, protected, content_types, body_limits), which
 * tools/test-model.php and tools/test-setup.py hold to the same table of taken and refused entries.
 */
class Exclusion
{
    /* never taken away: the Core Rule Set's start, its scores' evaluation, its reports, and this plugin's own rules */
    const PROTECTED = [[901000, 901999], [949000, 949999], [959000, 959999], [980000, 980999], [18000, 19999]];
    const RULES_MAX = 50;
    const CONTENT_TYPES_MAX = 32;
    /* the Core Rule Set 4's own (its rule 901162): a site's further ones are added to these */
    const CRS_CONTENT_TYPES = ['application/x-www-form-urlencoded', 'multipart/form-data', 'multipart/related', 'text/xml',
        'application/xml', 'application/soap+xml', 'application/json', 'application/cloudevents+json',
        'application/cloudevents-batch+json'];
    const BODY_DEFAULT = 13107200;
    const BODY_NOFILES_DEFAULT = 131072;

    /**
     * Whether ids $first to $last meet a rule never to be taken away.
     */
    public static function isProtected($first, $last)
    {
        foreach (self::PROTECTED as [$low, $high]) {
            if ($first <= $high && $low <= $last) {
                return true;
            }
        }
        return false;
    }

    /**
     * [[first, last]] of a comma-separated list of ids and ranges, each once, in order; null where one is no
     * id, a range runs backwards, one is protected, there is none or there are more than RULES_MAX.
     */
    public static function ruleIds($raw)
    {
        $out = [];
        foreach (explode(',', (string)$raw) as $item) {
            $item = trim($item);
            if ($item === '') {
                continue;
            }
            if (!preg_match('/^([0-9]{1,7})(?:-([0-9]{1,7}))?$/D', $item, $m)) {
                return null;
            }
            $first = (int)$m[1];
            $last = isset($m[2]) && $m[2] !== '' ? (int)$m[2] : $first;
            if ($first < 1 || $last < $first || self::isProtected($first, $last)) {
                return null;
            }
            if (!in_array([$first, $last], $out, true)) {
                $out[] = [$first, $last];
            }
        }
        return count($out) > 0 && count($out) <= self::RULES_MAX ? $out : null;
    }

    /**
     * A site's further content types, lower case, each once, the Core Rule Set's own left out; null where one is
     * not a content type.
     */
    public static function contentTypes($raw)
    {
        $out = [];
        foreach (explode(',', (string)$raw) as $item) {
            $item = strtolower(trim($item));
            if ($item === '') {
                continue;
            }
            if (!preg_match('#^[a-z0-9][a-z0-9!\#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!\#$&^_.+-]{0,126}$#D', $item)) {
                return null;
            }
            if (!in_array($item, $out, true) && !in_array($item, self::CRS_CONTENT_TYPES, true)) {
                $out[] = $item;
            }
        }
        return $out;
    }

    /**
     * [with files, without] in bytes: a site's own, given in MiB and KiB ('' for none), or modsecurity.conf's.
     */
    public static function bodyLimits($mib, $kib)
    {
        $mib = trim((string)$mib);
        $kib = trim((string)$kib);
        return [
            ctype_digit($mib) && (int)$mib > 0 ? (int)$mib * 1048576 : self::BODY_DEFAULT,
            ctype_digit($kib) && (int)$kib > 0 ? (int)$kib * 1024 : self::BODY_NOFILES_DEFAULT,
        ];
    }
}
