<?php

declare(strict_types=1);

// Root-owned runtime, outside the document root. Called only by the exact
// personal-settings recipe, never as an independent public endpoint.
require_once __DIR__ . '/bridge.php';
require_once __DIR__ . '/src/PersonalAction.php';

use ILIAS\Authentication\Password\LocalUserPasswordManager;
use IliasMfa\EnrollmentStore;
use IliasMfa\AuditStore;
use IliasMfa\PersonalAction;
use IliasMfa\RecoveryCodes;
use IliasMfa\SecretCipher;
use IliasMfa\SqlAttemptGate071;
use IliasMfa\TotpService;

final class ilMfa62Personal
{
    private const FORM = 'mfa062_personal_form';

    /** No ID supplied by the browser. Exclude every system administrator,
     * the rescue identity, anonymous, inactive and external-auth accounts. */
    public static function eligible(ilObjUser $user, ilAuthSession $auth, int $rescue): bool
    {
        global $DIC;
        $uid = $user->getId();
        return defined('CLIENT_ID') && (string) CLIENT_ID !== ''
            && defined('ANONYMOUS_USER_ID') && defined('SYSTEM_ROLE_ID')
            && session_status() === PHP_SESSION_ACTIVE && session_id() !== ''
            && $uid > 0 && $uid !== $rescue && $uid !== (int) ANONYMOUS_USER_ID
            && $auth->isAuthenticated() && !$auth->isExpired() && $auth->getUserId() === $uid
            && $DIC->user()->getId() === $uid
            && !ilSession::get('used_external_auth_mode')
            && !$DIC->rbac()->review()->isAssigned($uid,(int) SYSTEM_ROLE_ID)
            && ilObjUser::_lookupActive($uid)
            && in_array(ilObjUser::_lookupAuthMode($uid),['local','default'],true)
            && (int) ilAuthUtils::_getAuthMode(ilObjUser::_lookupAuthMode($uid)) === ilAuthUtils::AUTH_LOCAL;
    }

    /** Same key ownership/permissions as the existing login bridge. */
    private static function key(): string
    {
        $path = '/etc/ilias-mfa/master.key';
        $dir = @lstat(dirname($path));
        $file = @lstat($path);
        if (!is_array($dir) || ($dir['mode'] & 0170000) !== 0040000
            || $dir['uid'] !== 0 || ($dir['mode'] & 0022) !== 0
            || !is_array($file) || ($file['mode'] & 0170000) !== 0100000
            || $file['uid'] !== 0 || ($file['mode'] & 0037) !== 0
            || $file['nlink'] !== 1 || $file['size'] !== 32) throw new RuntimeException('MFA key unavailable.');
        $key = @file_get_contents($path,false,null,0,33);
        if (!is_string($key) || strlen($key) !== 32) throw new RuntimeException('MFA key unavailable.');
        return $key;
    }

    private static function password(array $row, string $password): bool
    {
        if ((int)($row['active'] ?? 0) !== 1 || !in_array($row['auth_mode'] ?? null,['local','default'],true)
            || (int)ilAuthUtils::_getAuthMode($row['auth_mode']) !== ilAuthUtils::AUTH_LOCAL
            || !is_string($row['passwd'] ?? null) || $row['passwd'] === ''
            || !is_string($row['passwd_enc_type'] ?? null) || !array_key_exists('passwd_salt',$row)) return false;
        // The native encoder verifies the current locked row without
        // LocalUserPasswordManager::verifyPassword's opportunistic rehash.
        // Rehash remains the responsibility of the regular native login.
        $manager = LocalUserPasswordManager::getInstance();
        if (!$manager->isEncodingTypeSupported($row['passwd_enc_type'])) return false;
        $encoder = $manager->getEncoderFactory()->getEncoderByName($row['passwd_enc_type']);
        return $encoder->isPasswordValid($row['passwd'],$password,(string)$row['passwd_salt']);
    }

    private static function esc(string $s): string
    {
        return htmlspecialchars($s,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');
    }

    private static function tr(bool $fr, string $a, string $b): string
    {
        return self::esc($fr ? $a : $b);
    }

    /** All writes are CSRF-protected POSTs; the one-use form is consumed
     * before a password or TOTP attempt. No plaintext secrets in a session. */
    public static function render(ilObjUser $user, ilAuthSession $auth, int $rescue, string $epoch,
        string $action, bool $fr): string
    {
        global $DIC;
        $t = static fn(string $a,string $b): string => self::tr($fr,$a,$b);
        $html = '<h2>' . $t('Authentification à deux facteurs (MFA)','Two-factor authentication (MFA)') . '</h2>';
        try {
            if (headers_sent() || !self::eligible($user,$auth,$rescue)) {
                return $html . '<p>' . $t('Accès indisponible.','Access unavailable.') . '</p>';
            }
            header('Cache-Control: no-store, private, max-age=0');
            header('Pragma: no-cache');
            header('Referrer-Policy: no-referrer');
            $uid = $user->getId();
            $client = (string) CLIENT_ID;
            $db = $DIC->database();
            $store = new EnrollmentStore($db,new AuditStore($db));
            $status = $store->personalStatus($uid);
            $policy = $status['policy'];
            // Revalidate the live MFA proof even within a native request.
            if (($policy['required'] ?? false) && !ilMfa61Bridge::resume($uid,$epoch)) {
                return $html . '<p>' . $t('Reconnectez-vous.','Sign in again.') . '</p>';
            }
            $revision = $policy['revision'] ?? '';
            $canEnable = $policy === null && !$status['enrolled'];
            $canRenew = ($policy['required'] ?? false) && !($policy['setup'] ?? true) && $status['enrolled'];
            $now = time();
            $message = '';
            $request = $DIC->http()->request();
            if ($request->getMethod() === 'POST') {
                $state = ilSession::get(self::FORM);
                ilSession::clear(self::FORM);
                $posted = $request->getParsedBody();
                $posted = is_array($posted) ? $posted : [];
                $op = $posted['mfa62_action'] ?? null;
                $password = $posted['mfa62_password'] ?? null;
                $code = $posted['mfa62_code'] ?? null;
                $valid = PersonalAction::consume($state,$client,$uid,session_id(),$epoch,$revision,$now,
                    $posted['mfa62_csrf'] ?? null,$posted['mfa62_revision'] ?? null)
                    && ($posted['mfa62_confirm'] ?? null) === 'yes'
                    && (($op === 'enable' && $canEnable) || ($op === 'renew' && $canRenew));
                if ($valid) {
                    $gate = new SqlAttemptGate071($db,$client);
                    $result = $gate->run($uid,static function () use (
                        $gate,$uid,$client,$now,$password,$op,$code,$revision,$store,$user,$auth,$rescue,$epoch
                    ): array {
                        if (!$gate->reserve($client,$uid,$now)) return ['blocked'=>true];
                        if (!is_string($password) || $password === '' || strlen($password) > 4096) return [];
                        $verify = static fn(array $row): bool => self::eligible($user,$auth,$rescue)
                            && ($op !== 'renew' || ilMfa61Bridge::resume($uid,$epoch))
                            && self::password($row,$password);
                        if ($op === 'enable') {
                            self::key();
                            if ($store->personalAuthorize($uid,$now,$verify)) {
                                // This transition only succeeds on an account without policy/factor.
                                $gate->accept($uid);
                                return ['enabled'=>true];
                            }
                        }
                        if ($op === 'renew' && is_string($code)) {
                            $key = self::key();
                            $codes = $store->personalRenew($uid,$client,$revision,$code,$now,new SecretCipher($key),
                                new TotpService(),new RecoveryCodes(hash_hkdf('sha256',$key,32,'ILIAS-MFA/recovery/v1')),$verify);
                            if ($codes !== null) {
                                $gate->accept($uid);
                                return ['codes'=>$codes];
                            }
                        }
                        return [];
                    });
                    // No exit or native redirect while the DB lock is held.
                    if ($result['enabled'] ?? false) {
                        ilSession::clear('mfa10_pending_uid');
                        $auth->setAuthenticated(false,$uid);
                        header('Location: login.php',true,303);
                        exit;
                    }
                    if (isset($result['codes'])) {
                        $html .= '<div role="status" class="alert alert-success">'
                            . $t('Nouveaux codes enregistrés. Les anciens codes ne sont plus valides.',
                                'New codes saved. Previous codes are no longer valid.') . '</div><p>'
                            . $t('Conservez ces huit codes hors ligne. Ils ne seront plus affichés.',
                                'Save these eight codes offline. They will not be shown again.') . '</p><ul>';
                        foreach ($result['codes'] as $item) $html .= '<li><code>' . self::esc($item) . '</code></li>';
                        return $html . '</ul>';
                    }
                    $remaining = $gate->remaining($uid,time());
                    if ($remaining > 0) {
                        (new AuditStore($db))->record('personal_blocked',$uid,$uid,time());
                        $message = $t('Trop de tentatives. Patientez ','Too many attempts. Wait ')
                            . $remaining . $t(' secondes.',' seconds.');
                    }
                }
                if ($message === '') $message = $t('Opération refusée. Vérifiez le mot de passe, le code et l’état du compte.',
                    'Operation rejected. Check your password, code and account status.');
                $html .= '<div role="status" class="alert alert-warning">' . $message . '</div>';
                // Refresh live state after a rejected/concurrent request.
                $status = $store->personalStatus($uid);
                $policy = $status['policy'];
                if (($policy['required'] ?? false) && !ilMfa61Bridge::resume($uid,$epoch)) return $html
                    . '<p>' . $t('Reconnectez-vous.','Sign in again.') . '</p>';
                $revision = $policy['revision'] ?? '';
                $canEnable = $policy === null && !$status['enrolled'];
                $canRenew = ($policy['required'] ?? false) && !($policy['setup'] ?? true) && $status['enrolled'];
            }
            if (strtolower($request->getUri()->getScheme()) !== 'https') {
                $html .= '<div class="alert alert-warning">' . $t('HTTP : uniquement sur la VM isolée de qualification.',
                    'HTTP: isolated qualification VM only.') . '</div>';
            }
            $html .= '<p><strong>' . $t('MFA obligatoire','MFA required') . ' :</strong> '
                . (($policy['required'] ?? false) ? $t('Oui','Yes') : $t('Non','No')) . '</p>'
                . '<p><strong>' . $t('Facteur enregistré','Factor enrolled') . ' :</strong> '
                . ($status['enrolled'] ? $t('Oui','Yes') : $t('Non','No')) . '</p>';
            if ($canRenew) {
                $html .= '<p><strong>' . $t('Codes de récupération restants','Remaining recovery codes') . ' :</strong> '
                    . (int)$status['remaining'] . '</p>';
            }
            if (!$canEnable && !$canRenew) {
                ilSession::clear(self::FORM);
                return $html . '<p>' . $t('Adressez-vous à l’administrateur pour modifier cette politique.',
                    'Contact the administrator to change this policy.') . '</p>';
            }
            $state = PersonalAction::issue($client,$uid,session_id(),$epoch,$revision,time());
            ilSession::set(self::FORM,$state);
            $html .= '<form method="post" action="' . self::esc($action) . '">'
                . '<input type="hidden" name="mfa62_action" value="' . ($canEnable ? 'enable' : 'renew') . '">'
                . '<input type="hidden" name="mfa62_csrf" value="' . self::esc($state['token']) . '">'
                . '<input type="hidden" name="mfa62_revision" value="' . self::esc($revision) . '">'
                . '<div class="form-group"><label for="mfa62_password">' . $t('Mot de passe actuel','Current password')
                . '</label><input id="mfa62_password" name="mfa62_password" type="password" class="form-control"'
                . ' autocomplete="current-password" maxlength="4096" required></div>';
            if ($canRenew) {
                $html .= '<div class="form-group"><label for="mfa62_code">' . $t('Nouveau code TOTP','Fresh TOTP code')
                    . '</label><input id="mfa62_code" name="mfa62_code" type="text" inputmode="numeric"'
                    . ' autocomplete="one-time-code" maxlength="6" pattern="[0-9][0-9][0-9][0-9][0-9][0-9]" class="form-control" required></div>';
            }
            $html .= '<p><label><input type="checkbox" name="mfa62_confirm" value="yes" required> '
                . ($canEnable ? $t('Je souhaite imposer le MFA à mon compte. Je serai déconnecté et devrai enrôler mon facteur.',
                    'Require MFA for my account. I will be signed out and must enroll my factor.')
                    : $t('Je confirme le remplacement des anciens codes de récupération.',
                        'Replace my previous recovery codes.')) . '</label></p>'
                . '<button class="btn btn-primary" type="submit" name="cmd[showMfaSettings]" value="1">'
                . ($canEnable ? $t('Activer le MFA','Enable MFA') : $t('Renouveler les codes','Renew recovery codes'))
                . '</button></form>';
            return $html . '<p>' . $t('La désactivation et la réinitialisation du facteur restent réservées à l’administrateur.',
                'Disabling and resetting the factor remain administrator-only.') . '</p>';
        } catch (Throwable $e) {
            ilSession::clear(self::FORM);
            error_log('[ILIAS MFA 0.6.2] personal_operation_failed');
            return $html . '<p>' . $t('Fonction indisponible. Contactez l’administrateur.','Feature unavailable. Contact the administrator.') . '</p>';
        }
    }
}
