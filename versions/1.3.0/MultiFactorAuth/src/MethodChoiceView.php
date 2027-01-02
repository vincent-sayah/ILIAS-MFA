<?php
declare(strict_types=1);

namespace IliasMfa;

/** Presentation only: the password-bound challenge and eligibility checks
 * remain in the native controller and ilMfa61Bridge::methodAction(). */
final class MethodChoiceView
{
    private static function esc(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8', false);
    }

    /** The caller supplies the native POST URL and challenge token.
     * No policy decision, remote request or credential is generated here. */
    public static function render(bool $fr, bool $canEmail, string $action, string $csrf): string
    {
        $t = static fn(string $a, string $b): string => self::esc($fr ? $a : $b);
        $button = static fn(string $value, string $style, string $label): string =>
            '<button class="btn '.$style.'" type="submit" name="mfa10_step" value="'.$value.'">'.$label.'</button>';

        $html = '<section class="mfa-method-choice" aria-labelledby="mfa-method-choice-title">'
            . '<h3 id="mfa-method-choice-title">'.$t('Choisissez votre méthode de vérification', 'Choose your verification method').'</h3>'
            . '<p class="mfa-choice-intro">'.$t(
                'Pour protéger votre compte, vous devrez saisir un code de sécurité à six chiffres en complément de votre mot de passe à chaque connexion.',
                'To protect your account, you will enter a six-digit security code in addition to your password each time you sign in.'
            ).'</p>'
            . '<form method="post" action="'.self::esc($action).'">'
            . '<input type="hidden" name="mfa10_csrf" value="'.self::esc($csrf).'">'
            . '<div class="mfa-choice-grid'.($canEmail ? '' : ' mfa-choice-grid--single').'">'

            // TOTP is the preferred choice; the entire card is not a link.
            . '<section class="mfa-choice-card mfa-choice-card--recommended" aria-labelledby="mfa-choice-totp-title">'
            . '<p class="mfa-choice-badge mfa-choice-badge--recommended">'.$t('Recommandée', 'Recommended').'</p>'
            . '<h4 id="mfa-choice-totp-title">'.$t('Application d’authentification', 'Authenticator app').'</h4>'
            . '<p>'.$t(
                'Installez une application compatible TOTP sur votre téléphone Android ou votre iPhone.',
                'Install a TOTP-compatible app on your Android phone or iPhone.'
            ).'</p>'
            . '<h5>'.$t('Exemples d’applications', 'Example apps').'</h5>'
            . '<ul class="mfa-choice-apps">'
            . '<li><strong>Google Authenticator</strong> <span>— Android, iOS</span></li>'
            . '<li><strong>Microsoft Authenticator</strong> <span>— Android, iOS</span></li>'
            . '<li><strong>2FAS Authenticator</strong> <span>— Android, iOS</span></li>'
            . '<li><strong>Aegis Authenticator</strong> <span>— Android</span></li>'
            . '</ul>'
            . '<h5>'.$t('Comment ça marche ?', 'How it works').'</h5>'
            . '<ol class="mfa-choice-steps">'
            . '<li>'.$t('Installez l’application de votre choix sur votre téléphone.', 'Install your chosen app on your phone.').'</li>'
            . '<li>'.$t('Dans l’application, scannez le QR code ILIAS affiché à l’étape suivante (ou saisissez la clé manuellement).', 'In the app, scan the ILIAS QR code shown in the next step (or enter the secret key manually).').'</li>'
            . '<li>'.$t('À chaque connexion, ouvrez l’application et recopiez le code affiché.', 'Each time you sign in, open the app and enter the displayed code.').'</li>'
            . '</ol>'
            . '<p class="mfa-choice-detail">'.$t('Le code change toutes les 30 secondes. L’application peut générer les codes sans connexion Internet.',
                'The code changes every 30 seconds. The app can generate codes without an Internet connection.').'</p>'
            . '<div class="mfa-choice-actions">'.$button('choose_totp', 'btn-primary',
                $t('Choisir l’application', 'Choose the app')).'</div></section>';

        if ($canEmail) {
            $html .= '<section class="mfa-choice-card" aria-labelledby="mfa-choice-email-title">'
                . '<p class="mfa-choice-badge">'.$t('Sans application', 'No app needed').'</p>'
                . '<h4 id="mfa-choice-email-title">'.$t('Code par e-mail', 'Email code').'</h4>'
                . '<p>'.$t(
                    'Recevez votre code de sécurité à l’adresse de messagerie enregistrée dans votre compte ILIAS. Aucune application à installer.',
                    'Receive your security code at the email address registered in your ILIAS account. No app needs to be installed.'
                ).'</p>'
                . '<h5>'.$t('Comment ça marche ?', 'How it works').'</h5>'
                . '<ol class="mfa-choice-steps">'
                . '<li>'.$t('Saisissez votre identifiant et votre mot de passe ILIAS.', 'Enter your ILIAS username and password.').'</li>'
                . '<li>'.$t('ILIAS envoie un code à six chiffres dans votre messagerie.', 'ILIAS sends a six-digit code to your mailbox.').'</li>'
                . '<li>'.$t('Ouvrez le message reçu et saisissez le code dans ILIAS.', 'Open the received message and enter the code in ILIAS.').'</li>'
                . '</ol>'
                . '<p class="mfa-choice-detail">'.$t('Le code est valable au maximum cinq minutes et ne peut être utilisé qu’une seule fois.',
                    'The code is valid for up to five minutes and can be used only once.').'</p>'
                . '<p>'.$t('Vous devez pouvoir consulter votre messagerie à chaque connexion. Vérifiez les courriers indésirables si le message n’arrive pas.',
                    'You must be able to access your mailbox whenever you sign in. Check your spam folder if the message does not arrive.').'</p>'
                . '<p class="mfa-choice-security">'.$t('Cette méthode est moins protectrice qu’une application, notamment si votre messagerie est compromise.',
                    'This method provides less protection than an app, particularly if your email account is compromised.').'</p>'
                . '<div class="mfa-choice-actions">'.$button('choose_email', 'btn-default',
                    $t('Choisir le code par e-mail', 'Choose email code')).'</div></section>';
        }
        $html .= '</div>';
        if (!$canEmail) {
            $html .= '<p class="mfa-choice-notice">'.$t(
                'Le code par e-mail n’est pas disponible pour ce compte. Utilisez une application d’authentification.',
                'Email verification is not available for this account. Use an authenticator app.'
            ).'</p>';
        }
        $html .= '<p class="mfa-choice-notice"><strong>'.$t('Conseil de sécurité :', 'Security tip:').'</strong> '
            . $t('Ne communiquez jamais vos codes de vérification ni votre QR code à une autre personne.',
                'Never share your verification codes or QR code with anyone.').'</p>'
            . '<div class="mfa-choice-cancel">'.$button('cancel', 'btn-default', $t('Annuler', 'Cancel')).'</div>'
            . '</form></section>';
        return $html;
    }
}
