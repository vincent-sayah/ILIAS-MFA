"""0.6.1 recipe for exact ILIAS 10.2. Never change legacy recipe bytes."""
import re
import policy_recipe_102 as previous
from core_patch import require
from multi_core_patch import PatchSpec

MARKER = 'MultiFactorAuth 0.6.1: enrollment qualification'
REFERENCES = previous.REFERENCES
SESSION, PROVIDER, FRONTEND, GUI = previous.SESSION, previous.PROVIDER, previous.FRONTEND, previous.GUI

def gui(source):
    source = previous.gui(source)
    source = previous.replace_one(source, '        $token = null;\n        try {',
        '''        $token = null;
        $setup = null;
        $codes = [];
        try {''')
    source = previous.replace_one(source,
        """            $uid = ilMfaPolicyBridge::pendingUser();
            $token = $uid !== null && $uid !== @RESCUE@
                ? ilMfaPolicyBridge::token($uid, '@EPOCH@') : null;
            if ($token === null) {""",
        """            $codes = ilMfaPolicyBridge::takeEnrollmentCodes();
            $uid = ilMfaPolicyBridge::pendingUser();
            $token = $uid !== null && $uid !== @RESCUE@
                ? ilMfaPolicyBridge::token($uid, '@EPOCH@') : null;
            if ($token !== null && $uid !== null) {
                $setup = ilMfaPolicyBridge::setupDetails($uid,'@EPOCH@',$token);
            }
            if ($token === null) {""")
    source = previous.replace_one(source,
        """        $fr = $this->lng->getLangKey() === 'fr';
        if ($token === null) {""",
        """        $fr = $this->lng->getLangKey() === 'fr';
        header('Cache-Control: no-store, private, max-age=0');
        header('Pragma: no-cache');
        header('Referrer-Policy: no-referrer');
        if ($codes !== []) {
            $safe = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
            $html = '<h2>' . ($fr ? 'Facteur MFA enregistré' : 'MFA factor enrolled') . '</h2>'
                . '<p>' . ($fr ? 'Conservez ces huit codes de récupération à usage unique hors ligne. Ils ne seront plus affichés.'
                    : 'Save these eight one-use recovery codes offline. They will not be shown again.') . '</p><ul>';
            foreach ($codes as $code) $html .= '<li><code>' . $safe($code) . '</code></li>';
            $html .= '</ul><p>' . ($fr ? 'Reconnectez-vous avec votre mot de passe puis un nouveau code TOTP.'
                : 'Sign in again using your password and a fresh TOTP.') . '</p>'
                . '<p><a class="btn btn-primary" href="login.php">' . ($fr ? 'Retour à la connexion' : 'Return to login') . '</a></p>';
            $this->mainTemplate->setContent($html);
            $this->mainTemplate->printToStdout('DEFAULT', false, true);
            return;
        }
        if ($token === null) {""")
    source = previous.replace_one(source, "        header('Cache-Control: no-store');\n", "")
    # Refuse to render a stale setup if the setup-read failed; token is
    # reset in the catch so a storage error cannot turn into a different form.
    source = previous.replace_one(source, """        } catch (Throwable $e) {
        }
        $fr =""", """        } catch (Throwable $e) {
            $token = null;
        }
        $fr =""")
    source = previous.replace_one(source,
        """        $content .= '<p>' . ($fr ? 'Saisissez le code à six chiffres de votre application Authenticator.'
            : 'Enter the six-digit code from your authenticator application.') . '</p>'
            . '<form method="post" action="' . $action . '">'""",
        """        if ($setup !== null) {
            $content .= '<h3>' . ($fr ? 'Configurer votre application Authenticator' : 'Set up your authenticator') . '</h3>'
                . '<p>' . ($fr ? 'Scannez ce QR code ou saisissez la clé manuellement, puis confirmez avec un code à six chiffres.'
                    : 'Scan this QR code or enter the key manually, then confirm with a six-digit code.') . '</p>';
            if (is_string($setup['qr'])) {
                $content .= '<p><img width="320" height="320" style="max-width:100%;height:auto" src="'
                    . $escape($setup['qr']) . '" alt="' . ($fr ? 'QR code confidentiel' : 'Confidential QR code') . '"></p>';
            }
            $content .= '<p>' . ($fr ? 'Clé confidentielle' : 'Confidential key') . ' : <code>'
                . $escape($setup['secret']) . '</code></p><p>'
                . ($fr ? 'TOTP SHA-1, 6 chiffres, 30 secondes. Ne partagez jamais cette clé ni ce QR code.'
                    : 'TOTP SHA-1, 6 digits, 30 seconds. Never share this key or QR code.') . '</p>';
        } else {
            $content .= '<p>' . ($fr ? 'Saisissez un code TOTP à six chiffres ou un code de récupération.'
                : 'Enter a six-digit TOTP or a recovery code.') . '</p>';
        }
        $content .= '<form method="post" action="' . $action . '">'""")
    source = previous.replace_one(source,
        """            . '<input class="form-control" id="mfa10_code" name="mfa10_code" type="text" inputmode="numeric"'
            . ' autocomplete="one-time-code" maxlength="6" pattern="[0-9][0-9][0-9][0-9][0-9][0-9]" required>'""",
        """            . '<input class="form-control" id="mfa10_code" name="mfa10_code" type="text"'
            . ($setup !== null ? ' inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9][0-9][0-9][0-9][0-9][0-9]"'
                : ' autocomplete="one-time-code" maxlength="32"')
            . ' required>'""")
    return source

def recipe(rescue_uid, epoch):
    require(type(rescue_uid) is int and 0 <= rescue_uid <= 2147483647, 'Compte de secours invalide.')
    require(isinstance(epoch,str) and re.fullmatch(r'[0-9a-f]{64}',epoch), 'Génération invalide.')

    def transform(function):
        def apply(data):
            src = function(data.decode('utf-8')).replace('ilMfaPolicyBridge','ilMfa61Bridge')
            src = previous.replace_one(src, 'declare(strict_types=1);',
                'declare(strict_types=1);\n\n/* ' + MARKER + ' */')
            src = src.replace('@RESCUE@',str(rescue_uid)).replace('@EPOCH@',epoch)
            require('@UID@' not in src and '@RESCUE@' not in src and '@EPOCH@' not in src,'Paramètre non résolu.')
            return src.encode('utf-8')
        return apply
    return [PatchSpec(path,*REFERENCES[path],transform(fn))
        for path,fn in [(SESSION,previous.session),(PROVIDER,previous.provider),(FRONTEND,previous.frontend),(GUI,gui)]]
