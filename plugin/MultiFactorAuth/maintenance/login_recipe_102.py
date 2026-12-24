"""Closed pilot login recipe for exact ILIAS v10.2 sources only."""
import re
from core_patch import require
from multi_core_patch import PatchSpec

BASE = 'components/ILIAS/'
PROVIDER = BASE + 'Authentication/classes/Provider/class.ilAuthProviderDatabase.php'
FRONTEND = BASE + 'Authentication/classes/Frontend/class.ilAuthFrontend.php'
SESSION = BASE + 'Authentication/classes/class.ilAuthSession.php'
GUI = BASE + 'Init/classes/class.ilStartUpGUI.php'
MARKER = 'MultiFactorAuth 0.5.0: scoped login qualification'
REFERENCES = {
    PROVIDER: ('b376938e687ba86832d88a0e6c9bda2d8ed39e12', 'd93b46566af0759705f4f2a4b9d69d16b3e3d3a71c25429d583d773db9c7e4cb'),
    FRONTEND: ('886ded126dcc1cb9c800c39247fb848c0eecfe3e', '0a6cf88813e0fd238b2c46cb5fb90cd4c6c7217e2de41304df89453dccf31354'),
    SESSION: ('9da2b11d9611575696ff47cf33bdd5a8e8714266', '760e452bbce4e0e802c8d8bfe947c6adaa80fdeee46f6ed327767beb60cd21cb'),
    GUI: ('e7ed5df2e52a8e977311f6d87760b4577fef2135', 'f0a25e0d7c2d654e1973cc59d03783bb9e10b8714e0a2a56aa55e4a74851a86a'),
}


def replace_one(source, old, new):
    require(source.count(old) == 1, 'Ancre de recette absente ou ambiguë.')
    return source.replace(old, new, 1)


def provider(source):
    source = replace_one(source, '    private bool $verify_password = true;',
                         '''    private bool $verify_password = true;
    private ?string $mfa10_password_digest = null;

    public function mfa10PasswordDigest(): ?string
    {
        return $this->mfa10_password_digest;
    }''')
    source = replace_one(source, '        /** @var ilObjUser|null $user */',
                         '''        $this->mfa10_password_digest = null;
        /** @var ilObjUser|null $user */''')
    source = replace_one(source, '            if (!$this->verify_password || LocalUserPasswordManager::getInstance()->verifyPassword($user, $this->getCredentials()->getPassword())) {',
                         '''            $mfa10_digest = null;
            if ($user->getId() === @UID@) {
                try {
                    require_once dirname(__DIR__, 5) . '/.mfa-login-runtime/bridge.php';
                    if (!$this->verify_password || !ilMfaLoginBridge::standardAllowed()) {
                        $this->handleAuthenticationFail($status, 'err_wrong_login');
                        return false;
                    }
                    $mfa10_digest = hash('sha256', $user->getPasswd());
                } catch (Throwable $e) {
                    $this->handleAuthenticationFail($status, 'err_wrong_login');
                    return false;
                }
            }

            if (!$this->verify_password || LocalUserPasswordManager::getInstance()->verifyPassword($user, $this->getCredentials()->getPassword())) {
                $this->mfa10_password_digest = $mfa10_digest;''')
    return source


def frontend(source):
    source = replace_one(source, "    public const MIG_EXTERNAL_ACCOUNT = 'mig_ext_account';",
                         """    public const MFA10_PENDING = 6;
    public const MIG_EXTERNAL_ACCOUNT = 'mig_ext_account';""")
    # Same native frontend and account checks, but no password in the second
    # request. Only the server-side one-use grant can reach success.
    source = replace_one(source, '    protected function handleAuthenticationSuccess(ilAuthProviderInterface $provider): bool',
                         '''    public function mfa10Complete(string $csrf, string $code): bool
    {
        $this->resetStatus();
        $this->getStatus()->setStatus(ilAuthStatus::STATUS_AUTHENTICATION_FAILED);
        $this->getStatus()->setReason('err_wrong_login');
        if ($this->getAuthSession()->getUserId() !== (int) ANONYMOUS_USER_ID) {
            return false;
        }
        try {
            require_once dirname(__DIR__, 5) . '/.mfa-login-runtime/bridge.php';
            if (!ilMfaLoginBridge::submit(@UID@, '@EPOCH@', $csrf, $code)) {
                return false;
            }
            $this->getStatus()->setAuthenticatedUserId(@UID@);
            $this->getStatus()->setStatus(ilAuthStatus::STATUS_AUTHENTICATED);
            try {
                return $this->handleAuthenticationSuccess(new ilAuthProviderDatabase($this->getCredentials()));
            } finally {
                ilMfaLoginBridge::clearGrant();
            }
        } catch (Throwable $e) {
            $this->getStatus()->setStatus(ilAuthStatus::STATUS_AUTHENTICATION_FAILED);
            $this->getStatus()->setAuthenticatedUserId(ANONYMOUS_USER_ID);
            $this->getStatus()->setReason('err_wrong_login');
            return false;
        }
    }

    protected function handleAuthenticationSuccess(ilAuthProviderInterface $provider): bool''')
    source = replace_one(source, '        // check if profile is complete',
                         '''        // MultiFactorAuth: before all successful-login side effects.
        if ($user->getId() === @UID@) {
            $pending = false;
            try {
                require_once dirname(__DIR__, 5) . '/.mfa-login-runtime/bridge.php';
                if (!ilMfaLoginBridge::hasGrant(@UID@, '@EPOCH@')) {
                    $pending = $provider instanceof ilAuthProviderDatabase
                        && ilMfaLoginBridge::begin($this, $this->getAuthSession(), @UID@, '@EPOCH@', $provider->mfa10PasswordDigest());
                    $this->getStatus()->setAuthenticatedUserId(ANONYMOUS_USER_ID);
                    $this->getStatus()->setStatus($pending ? self::MFA10_PENDING : ilAuthStatus::STATUS_AUTHENTICATION_FAILED);
                    $this->getStatus()->setReason('err_wrong_login');
                    return false;
                }
            } catch (Throwable $e) {
                $this->getStatus()->setAuthenticatedUserId(ANONYMOUS_USER_ID);
                $this->getStatus()->setStatus(ilAuthStatus::STATUS_AUTHENTICATION_FAILED);
                $this->getStatus()->setReason('err_wrong_login');
                return false;
            }
        }

        // check if profile is complete''')
    return source


def session(source):
    source = replace_one(source, '        if ($user_id) {',
                         '''        // Old sessions cannot silently acquire an MFA proof.
        if ($user_id === @UID@ && !self::mfa10Resume()) {
            ilSession::clear('mfa10_login_proof');
            ilSession::set(self::SESSION_AUTH_USER_ID, ANONYMOUS_USER_ID);
            ilSession::set(self::SESSION_AUTH_AUTHENTICATED, false);
            ilSession::set(self::SESSION_AUTH_EXPIRED, 0);
            $user_id = (int) ANONYMOUS_USER_ID;
        }

        if ($user_id) {''')
    source = replace_one(source, '    public function setAuthenticated(bool $a_status, int $a_user_id): void\n    {',
                         '''    private static function mfa10Resume(): bool
    {
        try {
            require_once dirname(__DIR__, 4) . '/.mfa-login-runtime/bridge.php';
            return ilMfaLoginBridge::resume(@UID@, '@EPOCH@');
        } catch (Throwable $e) {
            return false;
        }
    }

    public function setAuthenticated(bool $a_status, int $a_user_id): void
    {
        if ($a_user_id === @UID@ && $a_status) {
            // No direct session creation, including non-form providers,
            // without a one-use grant in this very request.
            $this->authenticated = false;
            $this->user_id = (int) ANONYMOUS_USER_ID;
            ilSession::set(self::SESSION_AUTH_AUTHENTICATED, false);
            ilSession::set(self::SESSION_AUTH_USER_ID, ANONYMOUS_USER_ID);
            ilSession::clear('mfa10_login_proof');
            require_once dirname(__DIR__, 4) . '/.mfa-login-runtime/bridge.php';
            $grant = ilMfaLoginBridge::takeGrant(@UID@, '@EPOCH@');
            $this->regenerateId();
            ilMfaLoginBridge::issueProof($grant, @UID@, '@EPOCH@');
            $this->authenticated = true;
            $this->user_id = $a_user_id;
            ilSession::set(self::SESSION_AUTH_AUTHENTICATED, true);
            ilSession::set(self::SESSION_AUTH_USER_ID, $a_user_id);
            $this->setExpired(false);
            ilSession::clear('mfa10_pending');
            return;
        }
        ilSession::clear('mfa10_login_proof');
        if ($a_user_id === @UID@) {
            $a_user_id = (int) ANONYMOUS_USER_ID;
        }''')
    source = replace_one(source, '        $this->user_id = $a_id;',
                         '''        $this->user_id = $a_id === @UID@ && !self::mfa10Resume()
            ? (int) ANONYMOUS_USER_ID : $a_id;''')
    # Native logout destroys the existing session; revoke its pending challenge.
    source = replace_one(source, "        $this->getLogger()->debug('Logout called for: ' . $this->getUserId());",
                         """        if (ilSession::get('mfa10_pending')) {
            try {
                require_once dirname(__DIR__, 4) . '/.mfa-login-runtime/bridge.php';
                ilMfaLoginBridge::cancel(@UID@);
            } catch (Throwable $e) {
                // Destroy the native session even if challenge storage is down.
            }
        }
        $this->getLogger()->debug('Logout called for: ' . $this->getUserId());""")
    return source


def gui(source):
    # This command is already allowed as a safe POST by ILIAS.
    source = replace_one(source, '    private function doStandardAuthentication(): void\n    {',
                         '''    private function doStandardAuthentication(): void
    {
        if ($this->http->request()->getMethod() === 'POST') {
            $posted = $this->http->request()->getParsedBody();
            if (is_array($posted) && array_key_exists('mfa10_step', $posted)) {
                $this->mfa10Continue($posted);
                return;
            }
            if (ilSession::get('mfa10_pending')) {
                try {
                    require_once dirname(__DIR__, 4) . '/.mfa-login-runtime/bridge.php';
                    ilMfaLoginBridge::cancel(@UID@);
                } catch (Throwable $e) {
                    // A subsequent successful login regenerates the session.
                }
            }
        }''')
    old = '''            $frontend->authenticate();

            return $status;
        };'''
    source = replace_one(source, old,
                         '''            // Only native password authentication invoked here can start MFA.
            if ((int) ilObjUser::_loginExists($credentials->getUsername()) === @UID@) {
                try {
                    require_once dirname(__DIR__, 4) . '/.mfa-login-runtime/bridge.php';
                    ilMfaLoginBridge::enterStandard($frontend);
                    try {
                        $frontend->authenticate();
                    } finally {
                        ilMfaLoginBridge::leaveStandard();
                    }
                } catch (Throwable $e) {
                    $status->setStatus(ilAuthStatus::STATUS_AUTHENTICATION_FAILED);
                    $status->setAuthenticatedUserId(ANONYMOUS_USER_ID);
                    $status->setReason('err_wrong_login');
                }
            } else {
                $frontend->authenticate();
            }

            return $status;
        };''')
    anchor = '''        switch ($status->getStatus()) {
            case ilAuthStatus::STATUS_AUTHENTICATED:
                ilLoggerFactory::getLogger('auth')->debug(
                    'Authentication successful; Redirecting to starting page.'''
    source = replace_one(source, anchor,
                         '''        switch ($status->getStatus()) {
            case ilAuthFrontend::MFA10_PENDING:
                $this->mfa10Show(false);
                return;
            case ilAuthStatus::STATUS_AUTHENTICATED:
                ilLoggerFactory::getLogger('auth')->debug(
                    'Authentication successful; Redirecting to starting page.''')
    source = replace_one(source, '    private function showLoginForm(',
                         '''    private function mfa10Continue(array $posted = []): void
    {
        $csrf = $posted['mfa10_csrf'] ?? '';
        $code = $posted['mfa10_code'] ?? '';
        $action = $posted['mfa10_step'] ?? '';
        if ($this->authSession->getUserId() === (int) ANONYMOUS_USER_ID
            && is_string($csrf) && is_string($code) && is_string($action)) {
            try {
                require_once dirname(__DIR__, 4) . '/.mfa-login-runtime/bridge.php';
                $token = ilMfaLoginBridge::token(@UID@, '@EPOCH@');
                if ($token !== null && hash_equals($token, $csrf)) {
                    if ($action === 'cancel') {
                        ilMfaLoginBridge::cancel(@UID@);
                        $this->showLoginPage();
                        return;
                    }
                    if ($action === 'verify') {
                        $credentials = new ilAuthFrontendCredentials();
                        $status = ilAuthStatus::getInstance();
                        $factory = new ilAuthFrontendFactory();
                        $factory->setContext(ilAuthFrontendFactory::CONTEXT_STANDARD_FORM);
                        $frontend = $factory->getFrontend($this->authSession, $status, $credentials, []);
                        if ($frontend->mfa10Complete($csrf, $code)) {
                            ilInitialisation::redirectToStartingPage();
                            return;
                        }
                    }
                }
            } catch (Throwable $e) {
                // Do not expose code, exception trace, or storage details.
            }
        }
        $this->mfa10Show(true);
    }

    private function mfa10Show(bool $failed = false): void
    {
        $token = null;
        try {
            require_once dirname(__DIR__, 4) . '/.mfa-login-runtime/bridge.php';
            $token = ilMfaLoginBridge::token(@UID@, '@EPOCH@');
        } catch (Throwable $e) {
        }
        $fr = $this->lng->getLangKey() === 'fr';
        if ($token === null) {
            $this->mainTemplate->setOnScreenMessage('failure', $fr
                ? 'Validation expirée ou indisponible. Recommencez votre connexion.'
                : 'Verification expired or unavailable. Please sign in again.');
            $this->showLoginPage();
            return;
        }
        header('Cache-Control: no-store');
        $escape = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8', false);
        $action = $escape($this->ctrl->getFormAction($this, 'doStandardAuthentication'));
        $content = '<h2>' . ($fr ? 'Authentification à deux facteurs' : 'Two-factor authentication') . '</h2>';
        if ($failed) {
            $this->mainTemplate->setOnScreenMessage('failure', $fr
                ? 'Code non valide, expiré ou déjà utilisé.'
                : 'Invalid, expired or previously used code.');
        }
        $content .= '<p>' . ($fr ? 'Saisissez le code à six chiffres de votre application Authenticator.'
            : 'Enter the six-digit code from your authenticator application.') . '</p>'
            . '<form method="post" action="' . $action . '">'
            . '<input type="hidden" name="mfa10_csrf" value="' . $escape($token) . '">'
            . '<label for="mfa10_code">' . ($fr ? 'Code de sécurité' : 'Security code') . '</label>'
            . '<input class="form-control" id="mfa10_code" name="mfa10_code" type="text" inputmode="numeric"'
            . ' autocomplete="one-time-code" maxlength="6" pattern="[0-9][0-9][0-9][0-9][0-9][0-9]" required>'
            . '<p><button class="btn btn-primary" type="submit" name="mfa10_step" value="verify">'
            . ($fr ? 'Valider' : 'Verify') . '</button> '
            . '<button class="btn btn-default" type="submit" name="mfa10_step" value="cancel" formnovalidate>'
            . ($fr ? 'Annuler' : 'Cancel') . '</button></p></form>';
        $this->mainTemplate->setContent($content);
        $this->mainTemplate->printToStdout('DEFAULT', false, true);
    }

    private function showLoginForm(''')
    return source


def recipe(uid, epoch):
    require(type(uid) is int and 0 < uid <= 2147483647, 'Compte pilote invalide.')
    require(isinstance(epoch, str) and re.fullmatch(r'[0-9a-f]{64}', epoch), 'Génération invalide.')

    def transform(function):
        def apply(data):
            src = data.decode('utf-8')
            src = function(src)
            src = replace_one(src, 'declare(strict_types=1);',
                              'declare(strict_types=1);\n\n/* ' + MARKER + ' */')
            return src.replace('@UID@', str(uid)).replace('@EPOCH@', epoch).encode('utf-8')
        return apply

    # Session gate is first applied. All replacements and restoration require services stopped.
    return [PatchSpec(path, *REFERENCES[path], transform(fn))
            for path, fn in [(SESSION, session), (PROVIDER, provider), (FRONTEND, frontend), (GUI, gui)]]
