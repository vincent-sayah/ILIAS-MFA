"""0.7.1 GUI-only delta; legacy 0.6.3/0.7.0 bytes remain restorable."""
import personal_recipe_102 as previous
from multi_core_patch import PatchSpec
from policy_recipe_102 import replace_one

MARKER = 'MultiFactorAuth 0.7.1: rate-limit qualification'
GUI = previous.previous.GUI


def recipe(rescue, epoch):
    return with_rate_limit(previous.recipe(rescue, epoch), rescue, epoch)


def with_rate_limit(base_specs, rescue, epoch):
    """Apply the same GUI delta to explicitly version-qualified base specs."""
    specs = []
    for spec in base_specs:
        if spec.path != GUI:
            specs.append(spec)
            continue

        def transform(original, legacy=spec):
            source = legacy.replacement(original).decode('utf-8')
            source = replace_one(source, '        $setup = null;\n        $codes = [];',
                                 '        $setup = null;\n        $codes = [];\n        $blocked = 0;')
            source = replace_one(source,
                """            if ($token !== null && $uid !== null) {
                $setup = ilMfa61Bridge::setupDetails($uid,'""" + epoch + """',$token);
            }""",
                """            if ($uid !== null && $uid !== """ + str(rescue) + """) {
                $blocked = ilMfa61Bridge::blockedSeconds($uid,'""" + epoch + """');
                if ($blocked > 0) $token = null;
            }
            if ($token !== null && $uid !== null) {
                $setup = ilMfa61Bridge::setupDetails($uid,'""" + epoch + """',$token);
            }""")
            source = replace_one(source,
                """        if ($token === null) {
            $this->mainTemplate->setOnScreenMessage('failure', $fr
                ? 'Validation expirée ou indisponible. Recommencez votre connexion.'
                : 'Verification expired or unavailable. Please sign in again.');""",
                """        if ($token === null) {
            $this->mainTemplate->setOnScreenMessage('failure', $blocked > 0
                ? ($fr ? 'Authentification MFA temporairement bloquée. Patientez ' . $blocked . ' secondes avant de recommencer.'
                    : 'MFA authentication temporarily blocked. Wait ' . $blocked . ' seconds before trying again.')
                : ($fr ? 'Validation expirée ou indisponible. Recommencez votre connexion.'
                    : 'Verification expired or unavailable. Please sign in again.'));""")
            return replace_one(source,'/* MultiFactorAuth 0.6.1: enrollment qualification */',
                '/* MultiFactorAuth 0.6.1: enrollment qualification */\n/* ' + MARKER + ' */').encode('utf-8')

        specs.append(PatchSpec(spec.path,spec.original_git,spec.original_sha,transform))
    return specs
