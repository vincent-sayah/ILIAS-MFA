<?php
declare(strict_types=1);
/** @ilCtrl_IsCalledBy ilMultiFactorAuthConfigGUI: ilObjComponentSettingsGUI */
final class ilMultiFactorAuthConfigGUI extends ilPluginConfigGUI
{
    public function performCommand(string $cmd): void
    {
        $plugin = $this->getPluginObject();
        if ($cmd !== 'configure' || !$plugin instanceof ilMultiFactorAuthPlugin) return;
        require_once __DIR__ . '/class.ilMfa10AdminGUI.php';
        (new ilMfa10AdminGUI($plugin, $this, 'configure'))->render();
    }
}
