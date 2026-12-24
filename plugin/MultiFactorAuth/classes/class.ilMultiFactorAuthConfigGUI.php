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
        $content = '<h2>' . $text('status_title') . '</h2>'
            . '<div class="alert alert-warning">' . $text('activation_blocked') . '</div>'
            . '<p>' . $text('status_description') . '</p>';

        // The parent plugin GUI checks read access, not necessarily
        // administration privilege. Restrict changes to system administrators.
        // Never accept a target user or client from the HTTP request.
        $operatorId = (int) $DIC->user()->getId();
        if ($operatorId <= 0 || !defined('SYSTEM_ROLE_ID') || !defined('ANONYMOUS_USER_ID')
            || $operatorId === (int) ANONYMOUS_USER_ID
            || !$DIC->rbac()->review()->isAssigned($operatorId, (int) SYSTEM_ROLE_ID)
            || !defined('CLIENT_ID') || (string) CLIENT_ID === ''
            || $cmd !== 'configure') {
            $DIC['tpl']->setContent($content . '<p>' . $text('pilot_denied') . '</p>');
            return;
        }

        $entries = @scandir(dirname(__DIR__, 9));
        if ($entries === false || in_array('.mfa-core-patch', $entries, true)
            || in_array('.mfa-login-runtime', $entries, true)) {
            $DIC['tpl']->setContent('<h2>' . $text('status_title') . '</h2>'
                . '<div class="alert alert-warning">' . $text('login_maintenance_active') . '</div>');
            return;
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

        // One account selected by root, never by a request parameter. Keep
        // the administrator's prior factor intact and bind state to both
        // the authenticated operator and the target account.
        $root = dirname(__DIR__);
        try {
            require_once $root . '/src/PilotTarget.php';
            $target = PilotTarget::load(self::TARGET_FILE);
            $userId = $target->userId;
            $actualMode = ilObjUser::_lookupAuthMode($userId);
            $local = in_array($actualMode, ['local', 'default'], true)
                && (int) ilAuthUtils::_getAuthMode($actualMode) === ilAuthUtils::AUTH_LOCAL;
            if (!$target->isEligible(
                $operatorId,
                (int) ANONYMOUS_USER_ID,
                ilObjUser::_lookupLogin($userId),
                ilObjUser::_lookupActive($userId),
                $local,
                $DIC->rbac()->review()->isAssigned($userId, (int) SYSTEM_ROLE_ID)
            )) {
                throw new RuntimeException('Ineligible pilot account.');
            }
            // Never mutate test factors while a core transaction is active.
            $entries = @scandir(dirname(__DIR__, 9));
            if ($entries === false || in_array('.mfa-core-patch', $entries, true)) {
                throw new RuntimeException('Core transaction active.');
            }
        } catch (Throwable $exception) {
            ilSession::set(self::SESSION_KEY, []);
            $DIC['tpl']->setContent($content . '<p>' . $text('pilot_target_unavailable') . '</p>');
            return;
        }

        $content .= '<p><strong>' . $text('pilot_target_label') . '</strong> : '
            . $this->escape($target->login) . ' (ID ' . $userId . ')</p>';

        $instance = (string) CLIENT_ID;
        $now = time();
        $state = ilSession::get(self::SESSION_KEY);
        if (!is_array($state) || ($state['operator_id'] ?? null) !== $operatorId
            || ($state['user_id'] ?? null) !== $userId
            || ($state['target_login'] ?? null) !== $target->login
            || ($state['instance'] ?? null) !== $instance
            || !is_string($state['csrf'] ?? null)) {
            $state = [
                'operator_id' => $operatorId,
                'user_id' => $userId,
                'target_login' => $target->login,
                'instance' => $instance,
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
            require_once $root . '/vendor/mfa-otp-bootstrap.php';
            $key = $this->loadKey();
            $store = new ilMfa10FactorStore($DIC->database());
            $totp = new TotpService();
            $pilot = new PilotEnrollment($totp, new SecretCipher($key), $store);
            unset($key);

            if (!is_array($state['pending'] ?? null)
                || !$pilot->isPendingValid($state['pending'], $instance, $userId, $now)) {
                $state['pending'] = [];
            }
            $message = '';
            $success = false;
            if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
                $token = $_POST['mfa_csrf'] ?? null;
                $action = $_POST['mfa_action'] ?? null;
                $code = $_POST['mfa_code'] ?? '';
                if (!is_string($token) || !hash_equals($state['csrf'], $token)
                    || !is_string($action) || !is_string($code)) {
                    $message = 'pilot_bad_request';
                } else {
                    // Invalidate the form token on every legitimate submission.
                    $state['csrf'] = bin2hex(random_bytes(32));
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
                        case 'reset':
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

            if ($message !== '') {
                $content .= '<div role="status" class="alert '
                    . ($success ? 'alert-success' : 'alert-warning') . '">' . $text($message) . '</div>';
            }
            $record = $store->find($userId);
            if ($record !== null) {
                $state['pending'] = [];
                $content .= '<h3>' . $text('pilot_enrolled') . '</h3><p>'
                    . $text('pilot_wait_new_code') . '</p>'
                    . $this->form($plugin, $state['csrf'], 'verify', 'pilot_verify_button', true)
                    . $this->form($plugin, $state['csrf'], 'reset', 'pilot_reset_button', false, true);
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
        $DIC['tpl']->setContent($content);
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
