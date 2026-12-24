<?php

declare(strict_types=1);

use IliasMfa\PilotEnrollment;
use IliasMfa\PilotTarget;
use IliasMfa\ProvisioningQr;
use IliasMfa\SecretCipher;
use IliasMfa\TotpService;

/**
 * @ilCtrl_IsCalledBy ilMultiFactorAuthConfigGUI: ilObjComponentSettingsGUI
 */
final class ilMultiFactorAuthConfigGUI extends ilPluginConfigGUI
{
    private const SESSION_KEY = 'ilias_mfa10_target_enrollment';
    private const SELECTOR_KEY = 'ilias_mfa10_admin_selector_v060';
    private const TARGET_FILE = '/etc/ilias-mfa/pilot-user';
    private const KEY_FILE = '/etc/ilias-mfa/master.key';

    public function performCommand(string $cmd): void
    {
        global $DIC;
        $plugin = $this->getPluginObject();
        if (!$plugin instanceof ilMultiFactorAuthPlugin) {
            throw new LogicException('MultiFactorAuth plugin unavailable.');
        }

        $text = fn(string $key): string => $this->escape($plugin->txt($key));
        $content = '<h2>' . $text('status_title') . '</h2>';

        // The parent plugin GUI checks read access, not necessarily
        // administration privilege. Restrict changes to system administrators.
        // A login may be selected by an authorized operator using a CSRF-
        // protected POST. The canonical account and client are server-derived.
        $operatorId = (int) $DIC->user()->getId();
        if ($operatorId <= 0 || !defined('SYSTEM_ROLE_ID') || !defined('ANONYMOUS_USER_ID')
            || $operatorId === (int) ANONYMOUS_USER_ID
            || !$DIC->rbac()->review()->isAssigned($operatorId, (int) SYSTEM_ROLE_ID)
            || !defined('CLIENT_ID') || (string) CLIENT_ID === ''
            || $cmd !== 'configure') {
            $DIC['tpl']->setContent($content . '<p>' . $text('pilot_denied') . '</p>');
            return;
        }

        try {
            $configuration = $plugin->configurationState();
            $active = $configuration['active'];
            $rescue = $configuration['rescue'];
            $epoch = $configuration['epoch'];
        } catch (Throwable $exception) {
            $DIC['tpl']->setContent('<h2>' . $text('status_title') . '</h2>'
                . '<div class="alert alert-warning">' . $text('login_maintenance_active') . '</div>');
            return;
        }

        $content .= '<div class="alert ' . ($active ? 'alert-info' : 'alert-warning') . '">'
            . $text($active ? 'policy_live' : 'policy_preparation') . '</div>'
            . '<p>' . $text('status_description') . '</p>';
        if ($active) {
            $content .= '<p>' . $text('policy_rescue_label') . ' : ID ' . $rescue . '</p>';
        }

        // The pilot intentionally uses the authenticated administration page;
        // it does not mark the login as MFA-verified. Do not cache a response
        // which displays an enrollment secret.
        if (headers_sent()) {
            $DIC['tpl']->setContent($content . '<p>' . $text('pilot_unavailable') . '</p>');
            return;
        }
        header('Cache-Control: no-store, private, max-age=0');
        header('Pragma: no-cache');
        header('Referrer-Policy: no-referrer');

        if (empty($_SERVER['HTTPS']) || strtolower((string) $_SERVER['HTTPS']) === 'off') {
            $content .= '<div class="alert alert-warning">' . $text('pilot_http_warning') . '</div>';
        }

        // A verified policy deployment permits live policy changes.
        // Enrollment, verification and reset stay in original-core mode.
        $root = dirname(__DIR__);
        $instance = (string) CLIENT_ID;
        $selectionPost = ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST'
            && ($_POST['mfa_action'] ?? null) === 'select';
        try {
            require_once $root . '/src/PilotTarget.php';
            if (!class_exists(\IliasMfa\SqlUserPolicyStore::class, false)) {
                require_once $root . '/src/SqlUserPolicyStore.php';
            }
            require_once $root . '/classes/class.ilMfa10PolicyAdmin.php';
            $db = $DIC->database();
            if (!$db->tableExists(ilMfa10FactorStore::TABLE)
                || !$db->tableExists(\IliasMfa\SqlUserPolicyStore::TABLE)) {
                $DIC['tpl']->setContent($content . '<p>' . $text('pilot_schema_missing') . '</p>');
                return;
            }
            $admin = new ilMfa10PolicyAdmin($db);
            $policies = $admin->store();
            $selected = ilSession::get(self::SELECTOR_KEY);
            if (!is_array($selected) || ($selected['operator_id'] ?? null) !== $operatorId
                || ($selected['client'] ?? null) !== $instance
                || ($selected['epoch'] ?? null) !== $epoch
                || !is_string($selected['csrf'] ?? null)) {
                $selected = ['operator_id' => $operatorId, 'client' => $instance,
                    'csrf' => bin2hex(random_bytes(32)), 'uid' => 0, 'login' => '', 'epoch' => $epoch];
                // Migration convenience: use the former root selector as the
                // initial selection only. It no longer authorizes admin writes.
                try {
                    $initial = PilotTarget::load(self::TARGET_FILE);
                    $candidate = $this->eligibleAccount($initial->userId, $operatorId, $rescue);
                    if ($candidate !== null && hash_equals($initial->login, $candidate)) {
                        $selected['uid'] = $initial->userId;
                        $selected['login'] = $candidate;
                    }
                } catch (Throwable $e) {
                    // Manual selection is available if the old file is absent.
                }
            }
            if ($selectionPost) {
                $token = $_POST['mfa_select_csrf'] ?? null;
                $login = $_POST['mfa_login'] ?? null;
                if (!is_string($token) || !hash_equals($selected['csrf'], $token)) {
                    $content .= '<div role="status" class="alert alert-warning">' . $text('pilot_bad_request') . '</div>';
                } else {
                    $selected['csrf'] = bin2hex(random_bytes(32));
                    // Clear previous selection and pending enrollment even on
                    // a failed lookup: never act on the former account by mistake.
                    $selected['uid'] = 0;
                    $selected['login'] = '';
                    ilSession::set(self::SESSION_KEY, []);
                    if (is_string($login) && trim($login) !== '' && strlen($login) <= 255) {
                        $uid = (int) ilObjUser::_loginExists(trim($login));
                        $candidate = $this->eligibleAccount($uid, $operatorId, $rescue);
                        if ($candidate !== null) {
                            $selected['uid'] = $uid;
                            $selected['login'] = $candidate;
                        }
                    }
                    if ($selected['uid'] === 0) {
                        $content .= '<div role="status" class="alert alert-warning">' . $text('pilot_target_unavailable') . '</div>';
                    }
                }
            }
            ilSession::set(self::SELECTOR_KEY, $selected);
            $content .= $this->selectionForm($plugin, $selected['csrf']);
            $userId = (int) ($selected['uid'] ?? 0);
            $targetLogin = $this->eligibleAccount($userId, $operatorId, $rescue);
            if ($targetLogin === null || !is_string($selected['login'] ?? null)
                || !hash_equals($selected['login'], $targetLogin)) {
                ilSession::set(self::SESSION_KEY, []);
                $DIC['tpl']->setContent($content . $this->accountOverview($plugin, $admin, $active) . '<p>' . $text('policy_choose_account') . '</p>');
                return;
            }
        } catch (Throwable $exception) {
            ilSession::set(self::SESSION_KEY, []);
            $DIC['tpl']->setContent($content . '<p>' . $text('pilot_unavailable') . '</p>');
            return;
        }

        $content .= '<h3>' . $text('pilot_target_label') . ' : '
            . $this->escape($targetLogin) . ' (ID ' . $userId . ')</h3>';

        $now = time();
        $state = ilSession::get(self::SESSION_KEY);
        if (!is_array($state) || ($state['operator_id'] ?? null) !== $operatorId
            || ($state['user_id'] ?? null) !== $userId
            || ($state['target_login'] ?? null) !== $targetLogin
            || ($state['instance'] ?? null) !== $instance
            || ($state['epoch'] ?? null) !== $epoch
            || !is_string($state['csrf'] ?? null)) {
            $state = [
                'operator_id' => $operatorId,
                'user_id' => $userId,
                'target_login' => $targetLogin,
                'instance' => $instance,
                'epoch' => $epoch,
                'csrf' => bin2hex(random_bytes(32)),
                'pending' => [],
                'verify_count' => 0,
                'verify_until' => 0,
            ];
        }

        try {
            if (!$DIC->database()->tableExists(ilMfa10FactorStore::TABLE)) {
                $DIC['tpl']->setContent($content . '<p>' . $text('pilot_schema_missing') . '</p>');
                return;
            }
            $store = new ilMfa10FactorStore($DIC->database());
            $policy = $policies->find($userId);
            $pilot = null;
            $totp = null;
            if (!$active) {
                require_once $root . '/vendor/mfa-otp-bootstrap.php';
                $key = $this->loadKey();
                $totp = new TotpService();
                $pilot = new PilotEnrollment($totp, new SecretCipher($key), $store);
                unset($key);
            }
            if ($pilot === null || !is_array($state['pending'] ?? null)
                || !$pilot->isPendingValid($state['pending'], $instance, $userId, $now)) {
                $state['pending'] = [];
            }
            $message = '';
            $success = false;
            if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && !$selectionPost) {
                $token = $_POST['mfa_csrf'] ?? null;
                $action = $_POST['mfa_action'] ?? null;
                $code = $_POST['mfa_code'] ?? '';
                if (!is_string($token) || !hash_equals($state['csrf'], $token)
                    || !is_string($action) || !is_string($code)) {
                    $message = 'pilot_bad_request';
                } else {
                    // Invalidate the form token on every legitimate submission.
                    $state['csrf'] = bin2hex(random_bytes(32));
                    if ($active && !in_array($action, ['policy_enable', 'policy_disable'], true)) {
                        $message = 'policy_factor_maintenance';
                    } else {
                    switch ($action) {
                        case 'begin':
                            if ($store->find($userId) !== null || $state['pending'] !== []) {
                                $message = 'pilot_bad_request';
                                break;
                            }
                            $state['pending'] = $pilot->begin($instance, $userId, $now);
                            break;
                        case 'cancel':
                            $state['pending'] = [];
                            $message = 'pilot_cancelled';
                            $success = true;
                            break;
                        case 'confirm':
                            if ($pilot->confirm($state['pending'], $instance, $userId, $code, $now)) {
                                $message = 'pilot_confirmed';
                                $success = true;
                            } else {
                                $message = 'pilot_invalid_code';
                            }
                            break;
                        case 'verify':
                            // Pilot-only rate limiting in the current admin session.
                            // The login flow will require persistent throttling.
                            if ($now >= (int) ($state['verify_until'] ?? 0)) {
                                $state['verify_until'] = $now + 300;
                                $state['verify_count'] = 0;
                            }
                            if ((int) $state['verify_count'] >= 5) {
                                $message = 'pilot_rate_limited';
                                break;
                            }
                            $state['verify_count']++;
                            $success = $pilot->verify($instance, $userId, $code, $now);
                            $message = $success ? 'pilot_verified' : 'pilot_invalid_code';
                            if ($success) {
                                $state['verify_count'] = 0;
                            }
                            break;
                        case 'policy_enable':
                        case 'policy_disable':
                            $revision = $_POST['mfa_revision'] ?? null;
                            if (!is_string($revision) || ($_POST['mfa_policy_confirm'] ?? null) !== 'yes') {
                                $message = 'policy_change_rejected';
                                break;
                            }
                            if ($action === 'policy_enable') {
                                // A confirmed factor must still be decryptable
                                // with the current deployment key. Disable must
                                // remain possible when that key is unavailable.
                                $factor = $store->find($userId);
                                if ($factor === null) {
                                    $message = 'policy_change_rejected';
                                    break;
                                }
                                $key = $this->loadKey();
                                $secret = (new SecretCipher($key))->decrypt($factor['ciphertext'], $instance, $userId);
                                sodium_memzero($secret);
                                unset($key, $factor);
                            }
                            if (!$policies->change($userId, $operatorId, $action === 'policy_enable',
                                    $revision === '' ? null : $revision, $now)) {
                                $message = 'policy_change_rejected';
                                break;
                            }
                            $success = true;
                            $message = $active ? 'policy_saved_live' : 'policy_saved';
                            break;
                        case 'reset':
                            if (($policy['required'] ?? false)) {
                                $message = 'policy_reset_blocked';
                                break;
                            }
                            if (($_POST['mfa_reset_confirm'] ?? null) !== 'yes') {
                                $message = 'pilot_bad_request';
                                break;
                            }
                            $store->remove($userId);
                            $state['pending'] = [];
                            $state['verify_count'] = 0;
                            $state['verify_until'] = 0;
                            $message = 'pilot_reset';
                            $success = true;
                            break;
                        default:
                            $message = 'pilot_bad_request';
                    }
                    }
                }
            }

            if ($message !== '') {
                $content .= '<div role="status" class="alert '
                    . ($success ? 'alert-success' : 'alert-warning') . '">' . $text($message) . '</div>';
            }
            $record = $store->find($userId);
            $policy = $policies->find($userId);
            $required = $policy['required'] ?? false;
            $content .= '<p><strong>' . $text($active ? 'policy_active_label' : 'policy_planned_label') . '</strong> : '
                . $text($required ? 'policy_yes' : 'policy_no') . '</p>';
            if ($required || $record !== null) {
                $content .= $this->policyForm($plugin, $state['csrf'], $required, $policy['revision'] ?? '', $active);
            }
            if ($active) {
                $content .= '<p><strong>' . $text('policy_factor_label') . '</strong> : '
                    . $text($record !== null ? 'policy_yes' : 'policy_no') . '</p>'
                    . '<p>' . $text('policy_factor_maintenance') . '</p>';
            } elseif ($record !== null) {
                $state['pending'] = [];
                $content .= '<h3>' . $text('pilot_enrolled') . '</h3><p>'
                    . $text('pilot_wait_new_code') . '</p>'
                    . $this->form($plugin, $state['csrf'], 'verify', 'pilot_verify_button', true)
                    . ($required ? '<p>' . $text('policy_reset_blocked') . '</p>'
                        : $this->form($plugin, $state['csrf'], 'reset', 'pilot_reset_button', false, true));
            } elseif ($pilot->isPendingValid($state['pending'], $instance, $userId, $now)) {
                $secret = $pilot->revealPending($state['pending'], $instance, $userId, $now);
                $content .= '<h3>' . $text('pilot_pending') . '</h3>';
                $qrAvailable = false;
                try {
                    // Render only an authorized, still-pending secret. No URL
                    // or external request carries the otpauth URI.
                    $qr = (new ProvisioningQr($totp))->dataUri($secret, $instance, $userId);
                    $content .= '<p>' . $text('pilot_qr_instructions') . '</p>'
                        . '<p><img src="' . $this->escape($qr) . '" alt="' . $text('pilot_qr_alt')
                        . '" width="320" height="320" style="max-width:100%;height:auto"></p>';
                    $qrAvailable = true;
                    unset($qr);
                } catch (Throwable $exception) {
                    // Keep the manual enrollment path available if GD,
                    // the QR library or its rendering is unavailable.
                    $content .= '<p role="status">' . $text('pilot_qr_unavailable') . '</p>';
                }
                $content .= '<details' . ($qrAvailable ? '' : ' open') . '><summary>'
                    . $text('pilot_manual_toggle') . '</summary>'
                    . '<p>' . $text('pilot_manual_instructions') . '</p>'
                    . '<p><strong>' . $text('pilot_manual_key') . ' :</strong> '
                    . '<code style="overflow-wrap:anywhere">' . $this->escape($secret) . '</code></p></details>'
                    . '<p>' . $text('pilot_expiry') . ' ' . $text('pilot_qr_confidential') . '</p>'
                    . $this->form($plugin, $state['csrf'], 'confirm', 'pilot_confirm_button', true)
                    . $this->form($plugin, $state['csrf'], 'cancel', 'pilot_cancel_button');
                unset($secret);
            } else {
                $state['pending'] = [];
                $content .= '<h3>' . $text('pilot_not_enrolled') . '</h3>'
                    . $this->form($plugin, $state['csrf'], 'begin', 'pilot_begin_button');
            }
        } catch (Throwable $exception) {
            // Avoid exposing a key, a secret, SQL details or a stack trace in UI.
            $content = '<h2>' . $text('status_title') . '</h2>'
                . '<p>' . $text('pilot_unavailable') . '</p>';
        } finally {
            ilSession::set(self::SESSION_KEY, $state);
        }
        try {
            $content .= $this->accountOverview($plugin, $admin, $active);
        } catch (Throwable $e) {
            $content .= '<p>' . $text('pilot_unavailable') . '</p>';
        }
        $DIC['tpl']->setContent($content);
    }

    /** Return the canonical login of an eligible active non-admin account. */
    private function eligibleAccount(int $uid, int $operatorId, int $rescue = 0): ?string
    {
        global $DIC;
        if ($uid <= 0 || $uid === $operatorId || $uid === $rescue || $uid === (int) ANONYMOUS_USER_ID
            || $DIC->rbac()->review()->isAssigned($uid, (int) SYSTEM_ROLE_ID)) {
            return null;
        }
        $login = ilObjUser::_lookupLogin($uid);
        $mode = ilObjUser::_lookupAuthMode($uid);
        if (!is_string($login) || $login === '' || !ilObjUser::_lookupActive($uid)
            || !in_array($mode, ['local', 'default'], true)
            || (int) ilAuthUtils::_getAuthMode($mode) !== ilAuthUtils::AUTH_LOCAL) {
            return null;
        }
        return $login;
    }

    private function selectionForm(ilMultiFactorAuthPlugin $plugin, string $csrf): string
    {
        global $DIC;
        $text = fn(string $key): string => $this->escape($plugin->txt($key));
        return '<h3>' . $text('policy_users') . '</h3><form method="post" action="'
            . $this->escape($DIC->ctrl()->getFormAction($this, 'configure')) . '">'
            . '<input type="hidden" name="mfa_select_csrf" value="' . $this->escape($csrf) . '">'
            . '<input type="hidden" name="mfa_action" value="select">'
            . '<div class="form-group"><label for="mfa_login">' . $text('policy_login_label') . '</label>'
            . '<input id="mfa_login" class="form-control" name="mfa_login" type="text" maxlength="255" required></div>'
            . '<p><button class="btn btn-primary" type="submit" name="cmd[configure]" value="1">'
            . $text('policy_select') . '</button></p></form>';
    }

    private function accountOverview(ilMultiFactorAuthPlugin $plugin, ilMfa10PolicyAdmin $admin, bool $active): string
    {
        $text = fn(string $key): string => $this->escape($plugin->txt($key));
        $rows = $admin->listedAccounts();
        $html = '<h3>' . $text('policy_overview') . '</h3>';
        if ($rows === []) {
            return $html . '<p>' . $text('policy_empty') . '</p>';
        }
        $html .= '<p>' . $text('policy_overview_limit') . '</p><div class="table-responsive">'
            . '<table class="table table-striped"><thead><tr>'
            . '<th scope="col">' . $text('policy_login_label') . '</th>'
            . '<th scope="col">' . $text('policy_factor_label') . '</th>'
            . '<th scope="col">' . $text($active ? 'policy_active_label' : 'policy_planned_label') . '</th></tr></thead><tbody>';
        foreach ($rows as $row) {
            $html .= '<tr><th scope="row">' . $this->escape((string) $row['login']) . ' (ID '
                . (int) $row['usr_id'] . ')</th><td>'
                . $text((int) $row['enrolled'] === 1 ? 'policy_yes' : 'policy_no') . '</td><td>'
                . $text((int) $row['mfa_required'] === 1 ? 'policy_yes' : 'policy_no') . '</td></tr>';
        }
        return $html . '</tbody></table></div>';
    }

    private function policyForm(ilMultiFactorAuthPlugin $plugin, string $csrf, bool $required, string $revision, bool $active): string
    {
        global $DIC;
        $text = fn(string $key): string => $this->escape($plugin->txt($key));
        return '<form method="post" action="' . $this->escape($DIC->ctrl()->getFormAction($this, 'configure')) . '">'
            . '<input type="hidden" name="mfa_csrf" value="' . $this->escape($csrf) . '">'
            . '<input type="hidden" name="mfa_revision" value="' . $this->escape($revision) . '">'
            . '<input type="hidden" name="mfa_action" value="' . ($required ? 'policy_disable' : 'policy_enable') . '">'
            . '<p><label><input type="checkbox" name="mfa_policy_confirm" value="yes" required> '
            . $text($active ? 'policy_confirm_live' : 'policy_confirm') . '</label></p>'
            . '<p><button class="btn btn-default" type="submit" name="cmd[configure]" value="1">'
            . $text($active ? ($required ? 'policy_disable_live' : 'policy_enable_live') : ($required ? 'policy_disable' : 'policy_enable')) . '</button></p></form>';
    }

    private function loadKey(): string
    {
        $file = self::KEY_FILE;
        // Root-owned key outside the web root and outside the ILIAS database.
        // Only owner read/write and group read are allowed.
        if (is_link($file) || !is_file($file) || !is_readable($file)
            || fileowner($file) !== 0 || (fileperms($file) & 0037) !== 0) {
            throw new RuntimeException('Invalid pilot key file.');
        }
        $key = @file_get_contents($file, false, null, 0, 33);
        if (!is_string($key) || strlen($key) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) {
            throw new RuntimeException('Invalid pilot key.');
        }
        return $key;
    }

    private function form(
        ilMultiFactorAuthPlugin $plugin,
        string $token,
        string $action,
        string $buttonKey,
        bool $code = false,
        bool $confirmReset = false
    ): string {
        global $DIC;
        $url = $this->escape($DIC->ctrl()->getFormAction($this, 'configure'));
        $text = fn(string $key): string => $this->escape($plugin->txt($key));
        $content = '<form method="post" action="' . $url . '" autocomplete="off">'
            . '<input type="hidden" name="mfa_csrf" value="' . $this->escape($token) . '">'
            . '<input type="hidden" name="mfa_action" value="' . $this->escape($action) . '">';
        if ($code) {
            // ILIAS HTML_Template_IT treats numeric brace expressions as
            // template placeholders. Spell out all six digit classes.
            $content .= '<div class="form-group"><label for="mfa_code_' . $action . '">'
                . $text('pilot_code_label') . '</label><input class="form-control"'
                . ' id="mfa_code_' . $action . '" name="mfa_code" type="text" inputmode="numeric"'
                . ' autocomplete="one-time-code" pattern="[0-9][0-9][0-9][0-9][0-9][0-9]" maxlength="6" required></div>';
        }
        if ($confirmReset) {
            $content .= '<p><label><input type="checkbox" name="mfa_reset_confirm" value="yes" required> '
                . $text('pilot_reset_confirm') . '</label></p>';
        }
        return $content . '<p><button class="btn btn-' . ($confirmReset ? 'default' : 'primary')
            . '" type="submit" name="cmd[configure]" value="1">' . $text($buttonKey) . '</button></p></form>';
    }

    private function escape(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}
