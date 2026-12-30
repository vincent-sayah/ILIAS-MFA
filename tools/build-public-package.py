#!/usr/bin/env python3
"""Developer-only generator: exact ILIAS recipes become PHP data, not Python code.
Usage: python3 tools/build-public-package.py --references /path/to/official/roots --output /tmp/public
The reference directory contains 10.2/ and 10.12/ (original official releases).
"""
import argparse
import difflib
import hashlib
import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'plugin/MultiFactorAuth/maintenance'))
from rate_recipe_102 import recipe as recipe102
from rate_recipe_1012 import recipe as recipe1012
from auth_boundary import REFERENCES
from multi_core_patch import PatchSpec

ADMIN_PATH = 'components/ILIAS/Authentication/classes/class.ilObjAuthSettingsGUI.php'
ADMIN_REFERENCES = {
    '10.2': ('42c3a581f1ba436cfe84b45b70ec7db5e1126a7d', '4dc9042d17c7e023ad78413739f09d9919ab5c05fa1f14056389f95bcba849f0'),
    '10.12': ('907e4d85d93e7797f8bd6724b15cbf7a9c4b4795', '18f6c27a035414376ef69bd1b9f9bb2a425dbc87923c96a00b9f8b16799ffbd3'),
}

def admin_patch(original):
    anchor = b"        if ($this->rbac_system->checkAccess('edit_permission', $this->object->getRefId())) {"
    assert original.count(anchor) == 1
    original = original.replace(anchor, b"""        // MultiFactorAuth 1.1.1: native administration
        if ($this->mfaAdminPlugin() !== null) {
            $this->tabs_gui->addTab('mfa_settings', 'MFA', $this->ctrl->getLinkTarget($this, 'mfaSettings'));
        }

""" + anchor, 1)
    anchor = b"    public function setSubTabs(string $a_tab): void"
    assert original.count(anchor) == 1
    return original.replace(anchor, b"""    private function mfaAdminPlugin(): ?ilMultiFactorAuthPlugin
    {
        global $DIC;
        if (!$this->rbac_system->checkAccess('visible,read', $this->object->getRefId())
            || !$this->rbac_system->checkAccess('write', $this->object->getRefId())
            || !defined('SYSTEM_ROLE_ID') || !defined('ANONYMOUS_USER_ID')
            || $DIC->user()->getId() <= 0 || $DIC->user()->getId() === (int) ANONYMOUS_USER_ID
            || !$DIC->rbac()->review()->isAssigned($DIC->user()->getId(), (int) SYSTEM_ROLE_ID)) {
            return null;
        }
        try {
            $repo = $DIC['component.repository'];
            if (!$repo->hasPluginId('mfa10') || !$repo->getPluginById('mfa10')->isActivated()) {
                return null;
            }
            $plugin = $DIC['component.factory']->getPlugin('mfa10');
            return $plugin instanceof ilMultiFactorAuthPlugin ? $plugin : null;
        } catch (Throwable $e) {
            return null;
        }
    }

    public function mfaSettingsObject(): void
    {
        $plugin = $this->mfaAdminPlugin();
        if ($plugin === null) {
            $this->tpl->setOnScreenMessage('failure', $this->lng->txt('permission_denied'));
            return;
        }
        $this->tabs_gui->activateTab('mfa_settings');
        require_once dirname(__DIR__, 4) . '/public/Customizing/global/plugins/Services/Authentication/AuthenticationHook/MultiFactorAuth/classes/class.ilMfa10AdminGUI.php';
        (new ilMfa10AdminGUI($plugin, $this, 'mfaSettings'))->render();
    }

""" + anchor, 1)

def portable_specs(version, native_recipe, uid, epoch):
    specs = []
    for spec in native_recipe(uid, epoch):
        def transform(original, spec=spec):
            return spec.transform(original).replace(b'/.mfa-login-runtime/', b'/.mfa/runtime/')
        specs.append(PatchSpec(spec.path, spec.original_git, spec.original_sha, transform))
    specs.append(PatchSpec(ADMIN_PATH, *ADMIN_REFERENCES[version], admin_patch))
    return specs


UID = 2147483629
EPOCH = 'f1234567890abcde' * 4

def data(references):
    versions = {}
    for version, recipe in [('10.2', recipe102), ('10.12', recipe1012)]:
        files = {}
        for spec in portable_specs(version, recipe, UID, EPOCH):
            original = (references / version / spec.path).read_bytes()
            replaced = spec.replacement(original)
            before, after = original.splitlines(keepends=True), replaced.splitlines(keepends=True)
            offsets = [0]
            for line in before:
                offsets.append(offsets[-1] + len(line))
            hunks = []
            for kind, a, b, c, d in difflib.SequenceMatcher(None, before, after, autojunk=False).get_opcodes():
                if kind != 'equal':
                    new = b''.join(after[c:d]).decode('utf-8').replace(str(UID), '@RESCUE@').replace(EPOCH, '@EPOCH@')
                    hunks.append({'offset': offsets[a], 'length': offsets[b]-offsets[a], 'text': new})
            # Independently apply the portable byte-offset representation with
            # several inputs, comparing to the already qualified recipe.
            for uid, epoch in [(UID, EPOCH), (6, '0'*64), (343,'1'*64), (2147483647,'a'*64)]:
                expected = next(s for s in portable_specs(version, recipe, uid,epoch) if s.path == spec.path).replacement(original)
                actual = original
                for h in reversed(hunks):
                    pos = h['offset']; end = pos + h['length']
                    actual = actual[:pos] + h['text'].replace('@RESCUE@',str(uid)).replace('@EPOCH@',epoch).encode('utf-8') + actual[end:]
                assert actual == expected, (version,spec.path,uid)
            files[spec.path] = {'sha256': spec.original_sha, 'git': spec.original_git, 'hunks': hunks}
        versions[version] = {'files': files, 'boundary': {p: {'git': g, 'sha256': s} for p,(g,s) in REFERENCES[version].items()}}
    return versions

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--references',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True)
    a=ap.parse_args()
    if a.output.exists(): raise SystemExit('Output must not exist')
    target=a.output/'MultiFactorAuth'; target.mkdir(parents=True)
    source=ROOT/'plugin/MultiFactorAuth'
    for name in ('classes','lang','sql','vendor'):
        shutil.copytree(source/name,target/name)
    shutil.copytree(ROOT/'src',target/'src')
    shutil.copytree(ROOT/'distribution'/'maintenance',target/'maintenance')
    shutil.copyfile(ROOT/'distribution'/'composer.json',target/'composer.json')
    # Runtime templates .txt are not loaded by the native Composer classmap and
    # are not executable in the public directory. They contain no secrets.
    (target/'maintenance'/'runtime').mkdir()
    for name in ('bridge','personal'):
        content=(source/'runtime'/('audit_'+name+'.php')).read_text()
        if name == 'personal':
            anchor="        return defined('CLIENT_ID')"
            assert content.count(anchor)==1
            content=content.replace(anchor,"        $repo = $DIC['component.repository'];\n        if (!$repo->hasPluginId('mfa10') || !$repo->getPluginById('mfa10')->isActivated()) return false;\n"+anchor,1)
        (target/'maintenance'/'runtime'/(name+'.php.txt')).write_text(content)
    (target/'maintenance'/'recipes.json').write_text(json.dumps(data(a.references),ensure_ascii=False,indent=2)+'\n')
    shutil.copyfile(ROOT/'distribution'/'class.ilMultiFactorAuthPlugin.php',target/'classes'/'class.ilMultiFactorAuthPlugin.php')
    shutil.copyfile(ROOT/'distribution'/'plugin.php',target/'plugin.php')
    for lang in ('fr','en'):
        path=target/'lang'/('ilias_'+lang+'.lang'); txt=path.read_text().replace('1.0.0','1.1.1')
        txt='\n'.join(line for line in txt.splitlines() if not line.startswith(('activation_blocked#:#','core_restore_required#:#')))+'\n'
        txt+=('activation_blocked#:#Préparez le raccord avec Composer, installez le plugin puis activez-le.\ncore_restore_required#:#Vérifiez le raccord ; pour désinstaller, restaurez d’abord le cœur avec composer mfa:restore.\n' if lang=='fr' else 'activation_blocked#:#Prepare the integration with Composer, install the plugin and then activate it.\ncore_restore_required#:#Verify the integration; before uninstalling, restore the core with composer mfa:restore.\n')
        txt+=(ROOT/'distribution'/f'diagnostic_{lang}.lang').read_text()
        path.write_text(txt)
    gui=target/'classes'/'class.ilMultiFactorAuthConfigGUI.php'; txt=gui.read_text()
    anchor="        $content .= '<div class=\"alert ' . ($active ? 'alert-info' : 'alert-warning')"
    assert txt.count(anchor)==1
    txt=txt.replace(anchor,"        if (!$plugin->isActive() || !$active) {\n            $this->show($content . '<p>' . $text('activation_blocked') . '</p>');\n            return;\n        }\n\n"+anchor,1)
    txt=txt.replace("final class ilMultiFactorAuthConfigGUI extends ilPluginConfigGUI", "final class ilMfa10AdminGUI")
    txt=txt.replace(" * @ilCtrl_IsCalledBy ilMultiFactorAuthConfigGUI: ilObjComponentSettingsGUI", " * Shared administration controller; route fixed by its native callers.")
    txt=txt.replace("    public function performCommand(string $cmd): void", """    public function __construct(private ilMultiFactorAuthPlugin $plugin, private object $owner, private string $command)
    {
        if (!in_array($command, ['configure','mfaSettings'], true)) throw new LogicException('Invalid MFA route.');
    }

    private function show(string $html): void
    {
        global $DIC;
        // Only these two fixed server-selected command names are allowed.
        $DIC['tpl']->setContent(str_replace('name="cmd[configure]"', 'name="cmd['.$this->command.']"', $html));
    }

    public function render(): void""")
    txt=txt.replace("$plugin = $this->getPluginObject();", "$plugin = $this->plugin;")
    txt=txt.replace("            || $cmd !== 'configure'", "        ")
    txt=txt.replace("$DIC['tpl']->setContent(", "$this->show(")
    # Restore the single output sink (the replacement above also matches it).
    txt=txt.replace("$this->show(str_replace(", "$DIC['tpl']->setContent(str_replace(")
    for method in ('getFormAction','getLinkTarget'):
        for comma in (', ', ','):
            txt=txt.replace(f"$DIC->ctrl()->{method}($this{comma}'configure')", f"$DIC->ctrl()->{method}($this->owner,$this->command)")
    # Send no-cache headers before diagnostic as well, including errors.
    start=txt.index('        // This admin interface never displays a TOTP secret')
    end=txt.index("        if (empty($_SERVER['HTTPS'])",start)
    headers=txt[start:end]
    txt=txt[:start]+txt[end:]
    anchor="        try {\n            $configuration = $plugin->configurationState();"
    txt=txt.replace(anchor,headers+anchor,1)
    # Diagnostic before configuration checks so a failed integrity check does
    # not hide the report. No request parameter can change filesystem rights.
    anchor="        try {\n            $configuration = $plugin->configurationState();"
    assert txt.count(anchor)==1
    txt=txt.replace(anchor, """        require_once __DIR__ . '/class.ilMfa10SecurityDiagnostic.php';
        $content .= ilMfa10SecurityDiagnostic::render($plugin, dirname(__DIR__, 9));
        $content .= '<p><a class="btn btn-default" href="'.$this->escape($DIC->ctrl()->getLinkTarget($this->owner,$this->command)).'">'
            . $text('diagnostic_refresh').'</a></p>';

""" + anchor,1)
    # Diagnostic also available when the core is inconsistent.
    txt=txt.replace("$this->show('<h2>' . $text('status_title') . '</h2>'", "$this->show($content",1)
    (target/'classes'/'class.ilMfa10AdminGUI.php').write_text(txt)
    gui.write_text("""<?php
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
""")
    shutil.copyfile(ROOT/'distribution'/'class.ilMfa10SecurityDiagnostic.php',target/'classes'/'class.ilMfa10SecurityDiagnostic.php')
    shutil.copyfile(ROOT/'distribution'/'README.md',a.output/'README.md')
    print('OK : 48 exact recipe comparisons (2 versions × 6 files × 4 contexts).')

if __name__=='__main__': main()
