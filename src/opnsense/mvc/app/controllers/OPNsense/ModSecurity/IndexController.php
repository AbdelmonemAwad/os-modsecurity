<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 */

namespace OPNsense\ModSecurity;

class IndexController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->generalForm = $this->getForm('general');
        $this->view->formDialogSite = $this->getForm('dialogSite');
        $this->view->formDialogExclusion = $this->getForm('dialogExclusion');
        $this->view->pick('OPNsense/ModSecurity/index');
    }
}
