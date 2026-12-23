<?php

declare(strict_types=1);

/**
 * @ilCtrl_IsCalledBy ilMultiFactorAuthConfigGUI: ilObjComponentSettingsGUI
 */
final class ilMultiFactorAuthConfigGUI extends ilPluginConfigGUI
{
    public function performCommand(string $cmd): void
    {
        global $DIC;
        $plugin = $this->getPluginObject();
        if (!$plugin instanceof ilMultiFactorAuthPlugin) {
            throw new LogicException('MultiFactorAuth plugin unavailable.');
        }

        // Read-only screen; no commands write to ILIAS or expose credentials.
        $escape = static fn(string $text): string => htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $content = '<h2>' . $escape($plugin->txt('status_title')) . '</h2>'
            . '<p>' . $escape($plugin->txt('activation_blocked')) . '</p>'
            . '<p>' . $escape($plugin->txt('status_description')) . '</p>';
        $DIC['tpl']->setContent($content);
    }
}
