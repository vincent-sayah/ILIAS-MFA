"""0.6.2: retain all four exact 0.6.1 login patches, add one settings tab."""
import enrollment_recipe_102 as previous
from multi_core_patch import PatchSpec
from core_patch import require

PERSONAL = 'components/ILIAS/User/classes/Settings/class.ilPersonalSettingsGUI.php'
MARKER = 'MultiFactorAuth 0.6.2: personal settings qualification'
REFERENCE = ('e9320b867ac73eb04cc0be9318632c737c8af805',
             '8d8dd84b5b12e21577bf8a41ad68f56b1061f613fdbe7f3b04101ab3b57b88fd')


def personal(source, rescue, epoch):
    source = previous.previous.replace_one(source,
        "                $cmd = $this->ctrl->getCmd('showGeneralSettings');\n                $this->$cmd();",
        """                $cmd = $this->ctrl->getCmd('showGeneralSettings');
                if ($cmd === 'showMfaSettings') {
                    $this->initSubTabs('showMfaSettings');
                    $this->tabs->activateTab('mfa_settings');
                    $this->setHeader();
                    require_once dirname(__DIR__, 5) . '/.mfa-login-runtime/personal.php';
                    $this->tpl->setContent(ilMfa62Personal::render(
                        $this->user, $this->auth_session, @RESCUE@, '@EPOCH@',
                        $this->ctrl->getFormAction($this, 'showMfaSettings'),
                        $this->lng->getLangKey() === 'fr'
                    ));
                    $this->tpl->printToStdout();
                    return;
                }
                $this->$cmd();""")
    source = previous.previous.replace_one(source,
        "        if (LocalUserPasswordManager::getInstance()->allowPasswordChange($this->user)) {",
        """        try {
            require_once dirname(__DIR__, 5) . '/.mfa-login-runtime/personal.php';
            if (ilMfa62Personal::eligible($this->user, $this->auth_session, @RESCUE@)) {
                $this->tabs->addTab('mfa_settings',
                    $this->lng->getLangKey() === 'fr' ? 'Double authentification (MFA)' : 'Two-factor authentication (MFA)',
                    $this->ctrl->getLinkTarget($this, 'showMfaSettings'));
            }
        } catch (Throwable $e) {
            // An unavailable personal tab must not break ordinary settings.
        }

        if (LocalUserPasswordManager::getInstance()->allowPasswordChange($this->user)) {""")
    return source.replace('@RESCUE@', str(rescue)).replace('@EPOCH@', epoch)


def recipe(rescue, epoch):
    specs = list(previous.recipe(rescue, epoch))
    def replacement(data):
        require(data.startswith(b'<?php\n'), 'Format de source inattendu.')
        source = data.decode('utf-8')
        require(MARKER not in source, 'Correctif personnel déjà présent.')
        source = personal(source,rescue,epoch)
        return (source.replace('<?php\n','<?php\n/* ' + MARKER + ' */\n',1)).encode('utf-8')
    specs.append(PatchSpec(PERSONAL, REFERENCE[0], REFERENCE[1], replacement))
    return specs
