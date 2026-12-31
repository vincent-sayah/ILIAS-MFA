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
            for uid, epoch in [(UID, EPOCH), (6, '0'*64), (343,'1'*64), (2147483647,'a'*64), (0,'b'*64)]:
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
            content=content.replace("        return defined('CLIENT_ID')", "        return $rescue === 0 && defined('CLIENT_ID')",1)
            content=content.replace("            && !$DIC->rbac()->review()->isAssigned($uid,(int) SYSTEM_ROLE_ID)\n", "",1)
            content=content.replace("    /** No ID supplied by the browser. Exclude every system administrator,\n     * the rescue identity, anonymous, inactive and external-auth accounts. */", "    /** All active local accounts after bootstrap finalization; identity is server-side. */",1)

        (target/'maintenance'/'runtime'/(name+'.php.txt')).write_text(content)
    (target/'maintenance'/'recipes.json').write_text(json.dumps(data(a.references),ensure_ascii=False,indent=2)+'\n')
    shutil.copyfile(ROOT/'distribution'/'class.ilMultiFactorAuthPlugin.php',target/'classes'/'class.ilMultiFactorAuthPlugin.php')
    shutil.copyfile(ROOT/'distribution'/'plugin.php',target/'plugin.php')
    for lang in ('fr','en'):
        path=target/'lang'/('ilias_'+lang+'.lang'); txt=path.read_text().replace('1.0.0','1.2.0')
        txt='\n'.join(line for line in txt.splitlines() if not line.startswith(('activation_blocked#:#','core_restore_required#:#')))+'\n'
        txt+=('activation_blocked#:#Préparez le raccord avec Composer, installez puis activez le plugin. Si le raccord initial exempte encore le compte d’installation, terminez la finalisation par Composer (voir README).\ncore_restore_required#:#Vérifiez le raccord ; pour désinstaller, restaurez d’abord le cœur avec composer mfa:restore.\n' if lang=='fr' else 'activation_blocked#:#Prepare the integration with Composer, install and activate the plugin. If the initial integration still exempts the installation account, complete finalization with Composer (see README).\ncore_restore_required#:#Verify the integration; before uninstalling, restore the core with composer mfa:restore.\n')
        txt+=(ROOT/'distribution'/f'diagnostic_{lang}.lang').read_text()
        path.write_text(txt)
    # The shared controller is now a maintained source rather than a series
    # of textual edits to the historical configuration GUI.
    gui=target/'classes'/'class.ilMultiFactorAuthConfigGUI.php'
    shutil.copyfile(ROOT/'distribution'/'class.ilMfa10AdminGUI.php',target/'classes'/'class.ilMfa10AdminGUI.php')
    role=target/'classes'/'class.ilMfa10RoleAdmin.php'
    txt=role.read_text()
    start=txt.index("        $html = '<h3>'.$t('role_dashboard')")
    end=txt.index("        if (!$active)",start)
    txt=txt[:start]+"""        $html = '<h3>'.$t('role_title').'</h3>'.$message.'<p>'.$t('role_scope').'</p>';
"""+txt[end:]
    role.write_text(txt)
    shutil.copytree(ROOT/'distribution'/'css',target/'css')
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
    print('OK : 60 exact recipe comparisons (2 versions × 6 files × 5 contexts).')

if __name__=='__main__': main()
