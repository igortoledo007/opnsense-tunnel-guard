<?php

/*
 * Copyright (C) 2026 Igor Toledo
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

namespace OPNsense\TunnelGuard;

use OPNsense\Base\IndexController as BaseIndexController;

class IndexController extends BaseIndexController
{
    public function indexAction()
    {
        $this->view->pick('OPNsense/TunnelGuard/index');
        $this->view->formDialogTunnel = $this->getForm('dialogTunnel');
        $this->view->formGridTunnel = $this->getFormGrid('dialogTunnel');
    }
}
