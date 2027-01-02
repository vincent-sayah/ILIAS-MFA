<?php

declare(strict_types=1);

use IliasMfa\EnrollmentStore;
use IliasMfa\AuditStore;
use IliasMfa\PilotTarget;

/**
 * Shared administration controller; route fixed by its native callers.
 */
final class ilMfa10AdminGUI
{
    private const SESSION_KEY = 'ilias_mfa61_admin_policy';
    private const SELECTOR_KEY = 'ilias_mfa10_admin_selector_v060';
    private const TARGET_FILE = '/etc/ilias-mfa/pilot-user';

    private const SECTIONS = [
        'diagnostic' => 'admin_tab_diagnostic',
        'dashboard' => 'admin_tab_dashboard',
        'users' => 'admin_tab_users',
        'roles' => 'admin_tab_roles',
        'audit' => 'admin_tab_audit',
    ];
    private const POST_FIELDS = [
        'users' => 'mfa_action',
        'roles' => 'mfa_role_action',
        'audit' => 'mfa_audit_action',
    ];
    private string $section = 'dashboard';

    /** Fixed routes only: never let a request choose the ILIAS command or
     * dispatch an action from a different section. */
    public static function requestSection(mixed $value, string $method, mixed $body): ?string
    {
        $section = $value ?? 'dashboard';
        if (!is_string($section) || !isset(self::SECTIONS[$section])) return null;
        if ($method === 'GET') return $section;
        if ($method !== 'POST' || !is_array($body) || !isset(self::POST_FIELDS[$section])) return null;
        $fields = array_values(array_filter(self::POST_FIELDS, static fn(string $field): bool => array_key_exists($field,$body)));
        $expected = self::POST_FIELDS[$section];
        return $fields === [$expected] && is_string($body[$expected]) ? $section : null;
    }

    private function sectionLink(string $section): string
    {
        global $DIC;
        $DIC->ctrl()->setParameter($this->owner,'mfa_section',$section);
        $url = $DIC->ctrl()->getLinkTarget($this->owner,$this->command);
        $DIC->ctrl()->setParameter($this->owner,'mfa_section',$this->section);
        return $url;
    }

    private function subTabs(): void
    {
        global $DIC;
        $tabs = $DIC->tabs();
        foreach (self::SECTIONS as $section=>$label) {
            $tabs->addSubTab('mfa_'.$section,$this->plugin->txt($label),$this->sectionLink($section));
        }
        $tabs->activateSubTab('mfa_'.$this->section);
    }

    public function __construct(private ilMultiFactorAuthPlugin $plugin, private object $owner, private string $command)
    {
        if (!in_array($command, ['configure','mfaSettings'], true)) throw new LogicException('Invalid MFA route.');
    }

    private function show(string $html): void
    {
        global $DIC;
        // Only these two fixed server-selected command names are allowed.
        $DIC['tpl']->setContent(str_replace('name="cmd[configure]"', 'name="cmd['.$this->command.']"', $html));
    }

    public function render(): void
    {
        global $DIC;
        $plugin = $this->plugin;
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
        ) {
            $this->show($content . '<p>' . $text('pilot_denied') . '</p>');
            return;
        }

        // This admin interface never displays a TOTP secret or recovery code.
        // Do not cache account/policy administration responses.
        if (headers_sent()) {
            $this->show($content . '<p>' . $text('pilot_unavailable') . '</p>');
            return;
        }
        header('Cache-Control: no-store, private, max-age=0');
        header('Pragma: no-cache');
        header('Referrer-Policy: no-referrer');

        $request = $DIC->http()->request();
        $body = $request->getParsedBody();
        $method = $request->getMethod();
        $isPost = $method === 'POST';
        $query = $request->getQueryParams();
        $section = self::requestSection($query['mfa_section'] ?? null,$method,$body);
        if ($section === null) {
            $this->subTabs();
            $this->show($content . '<p class="alert alert-warning">' . $text('pilot_bad_request') . '</p>');
            return;
        }
        $this->section = $section;
        $this->subTabs();
        $DIC->ctrl()->setParameter($this->owner,'mfa_section',$this->section);

        if ($section === 'diagnostic') {
            require_once __DIR__ . '/class.ilMfa10SecurityDiagnostic.php';
            $DIC['tpl']->addCss('./Customizing/global/plugins/Services/Authentication/AuthenticationHook/MultiFactorAuth/css/mfa-admin.css');
            $content .= ilMfa10SecurityDiagnostic::render($plugin, dirname(__DIR__, 9));
            $content .= '<p><a class="btn btn-default" href="'.$this->escape($this->sectionLink('diagnostic')).'">'
                . $text('diagnostic_refresh').'</a></p>';
            $this->show($content);
            return;
        }

        try {
            $configuration = $plugin->configurationState();
            $active = $configuration['active'];
            $rescue = $configuration['rescue'];
            $epoch = $configuration['epoch'];
        } catch (Throwable $exception) {
            $this->show($content . '<div class="alert alert-warning">' . $text('login_maintenance_active') . '</div>');
            return;
        }
        if (!$plugin->isActive() || !$active) {
            $this->show($content . '<p>' . $text('activation_blocked') . '</p>');
            return;
        }
        $root = dirname(__DIR__);
        $instance = (string) CLIENT_ID;
        if (empty($_SERVER['HTTPS']) || strtolower((string) $_SERVER['HTTPS']) === 'off') {
            $content .= '<div class="alert alert-warning">' . $text('pilot_http_warning') . '</div>';
        }

        // All actions still go through their original, CSRF-protected handlers.
        // The dashboard is read-only and does not create role or audit tokens.
        $url = $DIC->ctrl()->getFormAction($this->owner,$this->command);
        if ($section === 'dashboard' || $section === 'roles') {
            try {
                if (!class_exists(EnrollmentStore::class,false)) require_once $root.'/src/EnrollmentStore.php';
                if (!class_exists(AuditStore::class,false)) require_once $root.'/src/AuditStore.php';
                require_once $root.'/src/RolePolicyStore.php';
                $store = new \IliasMfa\RolePolicyStore($DIC->database(),$operatorId,$rescue,
                    (int)SYSTEM_ROLE_ID,(int)ANONYMOUS_USER_ID);
                if ($section === 'dashboard') {
                    $content .= '<h3>'.$text('admin_tab_dashboard').'</h3><div class="alert alert-info">'
                        .$text('policy_live').'</div><p>'.$text('status_description').'</p><p>'
                         .$text('policy_all_local_accounts').'</p><dl>';
                    foreach ($store->summary() as $key=>$value) {
                        $content .= '<dt>'.$text('role_count_'.$key).'</dt><dd>'.(int)$value.'</dd>';
                    }
                    $content .= '</dl><p>'.$text('role_clock').' : '.$this->escape(gmdate('Y-m-d H:i:s')).' UTC. '
                        .$text('role_clock_note').'</p>';
                } else {
                    require_once $root.'/classes/class.ilMfa10RoleAdmin.php';
                    $content .= ilMfa10RoleAdmin::render($plugin,$store,$isPost?$body:[], $operatorId,$instance,$epoch,$active,$url);
                }
            } catch (Throwable $e) {
                $content .= '<p role="status" class="alert alert-warning">'.$text('role_refused').'</p>';
                error_log('[ILIAS MFA 1.2.0] role_or_dashboard_unavailable');
            }
            $this->show($content);
            return;
        }
        if ($section === 'audit') {
            try {
                if (!class_exists(AuditStore::class,false)) require_once $root.'/src/AuditStore.php';
                require_once $root.'/classes/class.ilMfa10AuditAdmin.php';
                $auditDb = $DIC->database();
                if (!$auditDb->tableExists(AuditStore::TABLE)) throw new RuntimeException('Audit table unavailable.');
                $this->show($content . ilMfa10AuditAdmin::render(
                    $plugin,new AuditStore($auditDb),$isPost?$body:['mfa_audit_action'=>'show'],
                    $operatorId,$instance,$url,$this->sectionLink('users')));
            } catch (Throwable $e) {
                $this->show($content . '<p>' . $text('audit_unavailable') . '</p>');
            }
            return;
        }

        $selectionPost = $isPost && ($body['mfa_action'] ?? null) === 'select';
        try {
            require_once $root . '/src/PilotTarget.php';
            if (!class_exists(AuditStore::class,false)) require_once $root . '/src/AuditStore.php';
            if (!class_exists(\IliasMfa\SqlUserPolicyStore::class, false)) {
                require_once $root . '/src/SqlUserPolicyStore.php';
            }
            require_once $root . '/classes/class.ilMfa10PolicyAdmin.php';
            $db = $DIC->database();
            if (!$db->tableExists(ilMfa10FactorStore::TABLE)
                || !$db->tableExists(\IliasMfa\SqlUserPolicyStore::TABLE)
                || !$db->tableExists(AuditStore::TABLE)) {
                $this->show($content . '<p>' . $text('pilot_schema_missing') . '</p>');
                return;
            }
            $admin = new ilMfa10PolicyAdmin($db);
            if (!class_exists(EnrollmentStore::class, false)) {
                require_once $root . '/src/EnrollmentStore.php';
            }
            foreach (['EmailOtp','EmailOtpStore'] as $name) {
                if (!class_exists('IliasMfa\\'.$name,false)) require_once $root.'/src/'.$name.'.php';
            }
            $policies = new EnrollmentStore($db,new AuditStore($db));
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
                $token = $body['mfa_select_csrf'] ?? null;
                $login = $body['mfa_login'] ?? null;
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
                $this->show($content . $this->accountOverview($plugin, $admin, $active) . '<p>' . $text('policy_choose_account') . '</p>');
                return;
            }
        } catch (Throwable $exception) {
            ilSession::set(self::SESSION_KEY, []);
            $this->show($content . '<p>' . $text('pilot_unavailable') . '</p>');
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
            $state = ['operator_id'=>$operatorId,'user_id'=>$userId,'target_login'=>$targetLogin,
                'instance'=>$instance,'epoch'=>$epoch,'csrf'=>bin2hex(random_bytes(32))];
        }
        try {
            $store = new ilMfa10FactorStore($DIC->database());
            $policy = $policies->policy($userId);
            if ($isPost && !$selectionPost) {
                $token = $body['mfa_csrf'] ?? null;
                $action = $body['mfa_action'] ?? null;
                $revision = $body['mfa_revision'] ?? null;
                $success = false;
                if (is_string($token) && hash_equals($state['csrf'], $token)) {
                    $state['csrf'] = bin2hex(random_bytes(32));
                    if (is_string($action) && is_string($revision)
                        && ($body['mfa_policy_confirm'] ?? null) === 'yes'
                        && in_array($action, ['policy_enable','policy_disable','authorize','reset','force_totp','allow_email'], true)
                        && ($userId !== $operatorId || in_array($action,['policy_enable','authorize','force_totp'],true))
                        && $this->eligibleAccount($userId,$operatorId,$rescue) === $targetLogin) {
                        $operation = match ($action) {
                            'policy_enable'=>'enable', 'policy_disable'=>'disable', default=>$action,
                        };
                        $success = in_array($operation,['force_totp','allow_email'],true)
                            ? $policies->restrictMethod($userId,$operatorId,$revision===''?null:$revision,$operation==='force_totp',$now)
                            : $policies->change($userId,$operatorId,$operation,$revision===''?null:$revision,$now);
                    }
                }
                $content .= '<div role="status" class="alert ' . ($success ? 'alert-success' : 'alert-warning') . '">'
                    . $text($success ? ($active ? 'policy_saved_live' : 'policy_saved') : 'policy_change_rejected') . '</div>';
            }
            $record = $store->find($userId);
            $policy = $policies->policy($userId);
            $required = $policy['required'] ?? false;
            $setup = $policy['setup'] ?? false;
            $revision = $policy['revision'] ?? '';
            $content .= '<p><strong>' . $text($active ? 'policy_active_label' : 'policy_planned_label') . '</strong> : '
                . $text($required ? 'policy_yes' : 'policy_no') . '</p>'
                . '<p><strong>' . $text('policy_factor_label') . '</strong> : '
                . $text($record !== null ? 'policy_yes' : 'policy_no') . '</p>';
            if ($setup) {
                $content .= '<div class="alert alert-info">' . $text('policy_setup_pending') . '</div>';
            } elseif ($required && $record === null) {
                $content .= '<div class="alert alert-warning">' . $text('policy_setup_missing') . '</div>';
            }
            if (!($policy['totp_only']??false) && ($required || $record !== null) && ($userId !== $operatorId || !$required)) {
                $content .= $this->policyForm($plugin,$state['csrf'],$required,$revision,$active);
            }
            if ($record === null && !$setup) {
                $content .= $this->identityForm($plugin,$state['csrf'],$revision,'authorize');
            } elseif ($record !== null && $userId !== $operatorId) {
                $content .= $this->identityForm($plugin,$state['csrf'],$revision,'reset');
            }
            $content.='<p><strong>'.$text('method_label').'</strong> : '.($record===null?$text('policy_no'):$text('method_'.$record['method'])).'</p>';
            $content.='<p><strong>'.$text('method_totp_only').'</strong> : '.$text(($policy['totp_only']??false)?'policy_yes':'policy_no').'</p>';
            if (!($policy['totp_only']??false) && ($userId!==$operatorId||($record['method']??null)!=='email'))
                $content.=$this->methodForm($plugin,$state['csrf'],$revision,'force_totp');
            elseif (($policy['totp_only']??false)&&$userId!==$operatorId)
                $content.=$this->methodForm($plugin,$state['csrf'],$revision,'allow_email');
            if ($userId === $operatorId) $content .= '<p>' . $text('policy_self_protection') . '</p>';
            $content .= '<p>' . $text('policy_self_enrollment') . '</p>';
        } catch (Throwable $exception) {
            // Do not log the exception itself: native database errors may
            // include SQL values such as encrypted factor or recovery data.
            error_log('[ILIAS MFA 0.6.1] admin_policy_operation_failed');
            $content = '<h2>' . $text('status_title') . '</h2><p>' . $text('pilot_unavailable') . '</p>';
        } finally {
            ilSession::set(self::SESSION_KEY,$state);
        }
        try {
            $content .= $this->accountOverview($plugin, $admin, $active);
        } catch (Throwable $e) {
            $content .= '<p>' . $text('pilot_unavailable') . '</p>';
        }
        $this->show($content);
    }

    /** Return the canonical login of any eligible active local account. */
    private function eligibleAccount(int $uid, int $operatorId, int $rescue = 0): ?string
    {
        global $DIC;
        if ($uid <= 0 || $rescue !== 0 || $uid === (int) ANONYMOUS_USER_ID) {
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
            . $this->escape($DIC->ctrl()->getFormAction($this->owner,$this->command)) . '">'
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
        return '<form method="post" action="' . $this->escape($DIC->ctrl()->getFormAction($this->owner,$this->command)) . '">'
            . '<input type="hidden" name="mfa_csrf" value="' . $this->escape($csrf) . '">'
            . '<input type="hidden" name="mfa_revision" value="' . $this->escape($revision) . '">'
            . '<input type="hidden" name="mfa_action" value="' . ($required ? 'policy_disable' : 'policy_enable') . '">'
            . '<p><label><input type="checkbox" name="mfa_policy_confirm" value="yes" required> '
            . $text($active ? 'policy_confirm_live' : 'policy_confirm') . '</label></p>'
            . '<p><button class="btn btn-default" type="submit" name="cmd[configure]" value="1">'
            . $text($active ? ($required ? 'policy_disable_live' : 'policy_enable_live') : ($required ? 'policy_disable' : 'policy_enable')) . '</button></p></form>';
    }

    private function identityForm(ilMultiFactorAuthPlugin $plugin,string $csrf,string $revision,string $action): string
    {
        global $DIC;
        $text = fn(string $key): string => $this->escape($plugin->txt($key));
        return '<form method="post" action="' . $this->escape($DIC->ctrl()->getFormAction($this->owner,$this->command)) . '">'
            . '<input type="hidden" name="mfa_csrf" value="' . $this->escape($csrf) . '">'
            . '<input type="hidden" name="mfa_revision" value="' . $this->escape($revision) . '">'
            . '<input type="hidden" name="mfa_action" value="' . $this->escape($action) . '">'
            . '<p>' . $text($action === 'reset' ? 'policy_reset_warning' : 'policy_authorize_warning') . '</p>'
            . '<p><label><input type="checkbox" name="mfa_policy_confirm" value="yes" required> '
            . $text('policy_identity_confirm') . '</label></p>'
            . '<p><button class="btn btn-default" type="submit" name="cmd[configure]" value="1">'
            . $text($action === 'reset' ? 'policy_reset_personal' : 'policy_authorize_personal') . '</button></p></form>';
    }

    private function methodForm(ilMultiFactorAuthPlugin $plugin,string $csrf,string $revision,string $op): string
    {
        global $DIC;
        $text=fn(string $key): string=>$this->escape($plugin->txt($key));
        return '<form method="post" action="'.$this->escape($DIC->ctrl()->getFormAction($this->owner,$this->command)).'">'
            .'<input type="hidden" name="mfa_csrf" value="'.$this->escape($csrf).'">'
            .'<input type="hidden" name="mfa_revision" value="'.$this->escape($revision).'">'
            .'<input type="hidden" name="mfa_action" value="'.$this->escape($op).'">'
            .'<p>'.$text($op==='force_totp'?'method_force_warning':'method_allow_warning').'</p>'
            .'<p><label><input type="checkbox" name="mfa_policy_confirm" value="yes" required> '.$text('policy_identity_confirm').'</label></p>'
            .'<button class="btn btn-default" type="submit" name="cmd[configure]" value="1">'.$text('method_'.$op).'</button></form>';
    }

    private function escape(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}
