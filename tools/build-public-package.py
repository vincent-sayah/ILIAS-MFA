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

UID = 2147483629
EPOCH = 'f1234567890abcde' * 4

def data(references):
    versions = {}
    for version, recipe in [('10.2', recipe102), ('10.12', recipe1012)]:
        files = {}
        for spec in recipe(UID, EPOCH):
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
                expected = next(s for s in recipe(uid,epoch) if s.path == spec.path).replacement(original)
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
        path=target/'lang'/('ilias_'+lang+'.lang'); txt=path.read_text().replace('1.0.0','1.1.0')
        txt='\n'.join(line for line in txt.splitlines() if not line.startswith(('activation_blocked#:#','core_restore_required#:#')))+'\n'
        txt+=('activation_blocked#:#Préparez le raccord avec Composer, installez le plugin puis activez-le.\ncore_restore_required#:#Vérifiez le raccord ; pour désinstaller, restaurez d’abord le cœur avec composer mfa:restore.\n' if lang=='fr' else 'activation_blocked#:#Prepare the integration with Composer, install the plugin and then activate it.\ncore_restore_required#:#Verify the integration; before uninstalling, restore the core with composer mfa:restore.\n')
        path.write_text(txt)
    gui=target/'classes'/'class.ilMultiFactorAuthConfigGUI.php'; txt=gui.read_text()
    anchor="        $content .= '<div class=\"alert ' . ($active ? 'alert-info' : 'alert-warning')"
    assert txt.count(anchor)==1
    txt=txt.replace(anchor,"        if (!$plugin->isActive() || !$active) {\n            $DIC['tpl']->setContent($content . '<p>' . $text('activation_blocked') . '</p>');\n            return;\n        }\n\n"+anchor,1)
    gui.write_text(txt)
    shutil.copyfile(ROOT/'distribution'/'README.md',a.output/'README.md')
    print('OK : 40 exact recipe comparisons (2 versions × 5 files × 4 contexts).')

if __name__=='__main__': main()
