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

namespace OPNsense\ModSecurity\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Config;

/**
 * Settings' get and set, and the rows of the Sites and the Exclusions tabs - OPNsense's own; the model's checks
 * run at each save, the grids' switches among them.
 */
class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'modsecurity';
    protected static $internalModelClass = '\OPNsense\ModSecurity\ModSecurity';
    /* OPNsense's delBase() asks checkAndThrowSafeDelete() only where this is on: a site an exclusion names is then
       refused, with the exclusion's name, until the exclusion is deleted (2026-11-22, the second XGS 3300: off, a
       site three exclusions named was deleted, and the exclusions were left naming no site) */
    protected static $internalModelUseSafeDelete = true;

    public function searchSitesAction()
    {
        return $this->searchBase(
            'sites.site',
            ['enabled', 'description', 'hostnames', 'backend', 'certificate', 'mode', 'paranoia'],
            'hostnames'
        );
    }

    public function getSiteAction($uuid = null)
    {
        return $this->getBase('site', 'sites.site', $uuid);
    }

    public function addSiteAction()
    {
        return $this->addBase('site', 'sites.site');
    }

    public function setSiteAction($uuid)
    {
        return $this->setBase('site', 'sites.site', $uuid);
    }

    /* delBase() refuses a site an exclusion names (its checkAndThrowSafeDelete(), $internalModelUseSafeDelete above),
       with the exclusion's name */
    public function delSiteAction($uuid)
    {
        return $this->delBase('sites.site', $uuid);
    }

    public function searchExclusionsAction()
    {
        return $this->searchBase(
            'exclusions.exclusion',
            ['enabled', 'description', 'site', 'rules', 'path', 'target_type', 'target'],
            'site'
        );
    }

    public function getExclusionAction($uuid = null)
    {
        return $this->getBase('exclusion', 'exclusions.exclusion', $uuid);
    }

    public function addExclusionAction()
    {
        return $this->addBase('exclusion', 'exclusions.exclusion');
    }

    public function setExclusionAction($uuid)
    {
        return $this->setBase('exclusion', 'exclusions.exclusion', $uuid);
    }

    public function delExclusionAction($uuid)
    {
        return $this->delBase('exclusions.exclusion', $uuid);
    }

    /**
     * The Exclusions grid's switch: turning one on is checked first as a Save of it is, as for a site.
     */
    public function toggleExclusionAction($uuid, $enabled = null)
    {
        if ($this->request->isPost()) {
            Config::getInstance()->lock();
            $refused = $this->refusedOn((string)$uuid, $enabled, 'exclusions.exclusion');
            if ($refused !== '') {
                Config::getInstance()->unlock();
                throw new UserException($refused, gettext('This exclusion cannot be enabled'));
            }
        }
        return $this->toggleBase('exclusions.exclusion', $uuid, $enabled);
    }

    /**
     * The grid's switch. OPNsense's toggleBase() saves without the model's checks, so a site switched on with
     * a host name the published site has was saved, and at the next Apply took that name from it - the earlier
     * site in config.xml keeps a name (common.check_sites). Turning a site on is checked first as a Save of it
     * is (ModSecurity::performValidation(), only what changed), and refused with the model's words, in the
     * dialog OPNsense shows for an API's UserException - as delBase() refuses an item in use. Turning one off
     * is never refused.
     */
    public function toggleSiteAction($uuid, $enabled = null)
    {
        if ($this->request->isPost()) {
            Config::getInstance()->lock();
            $refused = $this->refusedOn((string)$uuid, $enabled);
            if ($refused !== '') {
                Config::getInstance()->unlock();
                throw new UserException($refused, gettext('This site cannot be enabled'));
            }
        }
        return $this->toggleBase('sites.site', $uuid, $enabled);
    }

    /**
     * What the model says against the items of $path - the sites, or the exclusions - of $uuids this switch
     * turns on, as one text; '' for nothing. Each is set on, the model checked, and each set back: toggleBase()
     * makes the change itself.
     */
    private function refusedOn($uuids, $enabled, $path = 'sites.site')
    {
        $model = $this->getModel();
        $turned = [];
        foreach (array_filter(explode(',', $uuids), 'strlen') as $uuid) {
            $node = $model->getNodeByReference($path . '.' . $uuid);
            if ($node === null || (string)$node->enabled === '1') {
                continue;
            }
            if ($enabled === null || (string)$enabled === '1') {
                $turned[$uuid] = (string)$node->enabled;
                $node->enabled = '1';
            }
        }
        if (!count($turned)) {
            return '';
        }
        $said = [];
        foreach ($model->performValidation() as $message) {
            foreach (array_keys($turned) as $uuid) {
                if (strpos($message->getField(), $path . '.' . $uuid . '.') === 0) {
                    $said[] = $message->getMessage();
                }
            }
        }
        foreach ($turned as $uuid => $was) {
            $model->getNodeByReference($path . '.' . $uuid)->enabled = $was;
        }
        return implode(' ', array_values(array_unique($said)));
    }
}
