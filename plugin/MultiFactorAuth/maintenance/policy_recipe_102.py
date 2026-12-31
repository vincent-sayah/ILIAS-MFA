"""Reversible individual-policy recipe for the exact official ILIAS 10.2.
The earlier single-account recipe stays unchanged for restoration.
"""
import re
import login_recipe_102 as old
from core_patch import require
from multi_core_patch import PatchSpec

MARKER = 'MultiFactorAuth 0.6.0-alpha2: individual policy qualification'
REFERENCES = old.REFERENCES
PROVIDER, FRONTEND, SESSION, GUI = old.PROVIDER, old.FRONTEND, old.SESSION, old.GUI
replace_one = old.replace_one


def provider(source):
    source = old.provider(source).replace('ilMfaLoginBridge', 'ilMfaPolicyBridge')
    source = replace_one(source, 'if ($user->getId() === @UID@) {',
                         'if ($user->getId() !== @RESCUE@) {')
    source = replace_one(source, """                    if (!$this->verify_password || !ilMfaPolicyBridge::standardAllowed()) {
                        $this->handleAuthenticationFail($status, 'err_wrong_login');
                        return false;
                    }
                    $mfa10_digest = hash('sha256', $user->getPasswd());""",
                         """                    if (ilMfaPolicyBridge::required($user->getId())) {
                        if (!$this->verify_password || !ilMfaPolicyBridge::standardAllowed()) {
                            $this->handleAuthenticationFail($status, 'err_wrong_login');
                            return false;
                        }
                        $mfa10_digest = hash('sha256', $user->getPasswd());
                    }""")
    return source


def frontend(source):
    source = old.frontend(source).replace('ilMfaLoginBridge', 'ilMfaPolicyBridge')
    source = replace_one(source, '    public function mfa10Complete(string $csrf, string $code): bool',
                         '''    private bool $mfa10_completing = false;

    public function mfa10Complete(string $csrf, string $code): bool''')
    source = replace_one(source, """            if (!ilMfaPolicyBridge::submit(@UID@, '@EPOCH@', $csrf, $code)) {
                return false;
            }
            $this->getStatus()->setAuthenticatedUserId(@UID@);""",
                         """            $uid = ilMfaPolicyBridge::pendingUser();
            if ($uid === null || $uid === @RESCUE@
                || !ilMfaPolicyBridge::submit($uid, '@EPOCH@', $csrf, $code)) {
                return false;
            }
            $this->getStatus()->setAuthenticatedUserId($uid);""")
    source = replace_one(source, '''            try {
                return $this->handleAuthenticationSuccess(new ilAuthProviderDatabase($this->getCredentials()));
            } finally {
                ilMfaPolicyBridge::clearGrant();
            }''',
                         '''            $this->mfa10_completing = true;
            try {
                return $this->handleAuthenticationSuccess(new ilAuthProviderDatabase($this->getCredentials()));
            } finally {
                $this->mfa10_completing = false;
                ilMfaPolicyBridge::clearGrant();
            }''')
    source = replace_one(source, '        if ($user->getId() === @UID@) {',
                         '''        $uid = $user->getId();
        if ($uid !== @RESCUE@ && $uid !== (int) ANONYMOUS_USER_ID) {''')
    source = replace_one(source, """                if (!ilMfaPolicyBridge::hasGrant(@UID@, '@EPOCH@')) {
                    $pending = $provider instanceof ilAuthProviderDatabase
                        && ilMfaPolicyBridge::begin($this, $this->getAuthSession(), @UID@, '@EPOCH@', $provider->mfa10PasswordDigest());""",
                         """                $required = ilMfaPolicyBridge::required($uid);
                $grant = ($required || $this->mfa10_completing)
                    && ilMfaPolicyBridge::hasGrant($uid, '@EPOCH@');
                if ($this->mfa10_completing && !$grant) {
                    throw new RuntimeException('MFA challenge changed.');
                }
                if ($required && !$grant) {
                    $pending = $provider instanceof ilAuthProviderDatabase
                        && ilMfaPolicyBridge::begin($this, $this->getAuthSession(), $uid, '@EPOCH@', $provider->mfa10PasswordDigest());""")
    return source


def session(source):
    source = replace_one(source, '        if ($user_id) {',
                         '''        // Recheck the live policy on each native session resume.
        if ($user_id && !self::mfa10Resume($user_id)) {
            $this->mfa10ClearIdentity();
            $user_id = (int) ANONYMOUS_USER_ID;
        }

        if ($user_id) {''')
    source = replace_one(source, '    public function setAuthenticated(bool $a_status, int $a_user_id): void\n    {',
                         '''    private static function mfa10Required(int $uid): bool
    {
        // Explicit root-chosen recovery identity; no database policy lookup
        // for it or for ILIAS' anonymous identity.
        if ($uid <= 0 || $uid === (int) ANONYMOUS_USER_ID || $uid === @RESCUE@) {
            return false;
        }
        require_once dirname(__DIR__, 4) . '/.mfa-login-runtime/bridge.php';
        return ilMfaPolicyBridge::required($uid);
    }

    private static function mfa10Resume(int $uid): bool
    {
        try {
            return !self::mfa10Required($uid) || ilMfaPolicyBridge::resume($uid, '@EPOCH@');
        } catch (Throwable $e) {
            return false;
        }
    }

    private function mfa10ClearIdentity(): void
    {
        $this->authenticated = false;
        $this->user_id = (int) ANONYMOUS_USER_ID;
        ilSession::clear('mfa10_login_proof');
        ilSession::set(self::SESSION_AUTH_USER_ID, ANONYMOUS_USER_ID);
        ilSession::set(self::SESSION_AUTH_AUTHENTICATED, false);
        ilSession::set(self::SESSION_AUTH_EXPIRED, 0);
    }

    public function setAuthenticated(bool $a_status, int $a_user_id): void
    {
        try {
            $required = self::mfa10Required($a_user_id);
        } catch (Throwable $e) {
            $this->mfa10ClearIdentity();
            if ($a_status) {
                throw new RuntimeException('MFA policy unavailable.');
            }
            $required = false;
            $a_user_id = (int) ANONYMOUS_USER_ID;
        }
        if ($required && $a_status) {
            // No direct session creation without a one-use, current-policy grant.
            $this->mfa10ClearIdentity();
            $grant = ilMfaPolicyBridge::takeGrant($a_user_id, '@EPOCH@');
            $this->regenerateId();
            ilMfaPolicyBridge::issueProof($grant, $a_user_id, '@EPOCH@');
            $this->authenticated = true;
            $this->user_id = $a_user_id;
            ilSession::set(self::SESSION_AUTH_AUTHENTICATED, true);
            ilSession::set(self::SESSION_AUTH_USER_ID, $a_user_id);
            $this->setExpired(false);
            ilSession::clear('mfa10_pending_uid');
            return;
        }
        ilSession::clear('mfa10_login_proof');
        if ($required) {
            $a_user_id = (int) ANONYMOUS_USER_ID;
        }
        if ($a_status) {
            ilSession::clear('mfa10_pending_uid');
        }''')
    source = replace_one(source, '        $this->user_id = $a_id;',
                         '''        if (!self::mfa10Resume($a_id)) {
            $this->mfa10ClearIdentity();
            return;
        }
        $this->user_id = $a_id;''')
    source = replace_one(source, "        $this->getLogger()->debug('Logout called for: ' . $this->getUserId());",
                         """        if (ilSession::get('mfa10_pending_uid')) {
            try {
                require_once dirname(__DIR__, 4) . '/.mfa-login-runtime/bridge.php';
                ilMfaPolicyBridge::cancelPending();
            } catch (Throwable $e) {
                ilSession::clear('mfa10_pending_uid');
            }
        }
        $this->getLogger()->debug('Logout called for: ' . $this->getUserId());""")
    return source


def gui(source):
    source = old.gui(source).replace('ilMfaLoginBridge', 'ilMfaPolicyBridge')
    source = source.replace("ilSession::get('mfa10_pending')", "ilSession::get('mfa10_pending_uid')")
    source = source.replace('ilMfaPolicyBridge::cancel(@UID@)', 'ilMfaPolicyBridge::cancelPending()')
    source = replace_one(source, '            if ((int) ilObjUser::_loginExists($credentials->getUsername()) === @UID@) {',
                         '''            $uid = (int) ilObjUser::_loginExists($credentials->getUsername());
            if ($uid > 0 && $uid !== @RESCUE@ && $uid !== (int) ANONYMOUS_USER_ID) {''')
    source = replace_one(source, """                $token = ilMfaPolicyBridge::token(@UID@, '@EPOCH@');""",
                         """                $uid = ilMfaPolicyBridge::pendingUser();
                $token = $uid !== null && $uid !== @RESCUE@
                    ? ilMfaPolicyBridge::token($uid, '@EPOCH@') : null;""")
    source = replace_one(source, """            $token = ilMfaPolicyBridge::token(@UID@, '@EPOCH@');""",
                         """            $uid = ilMfaPolicyBridge::pendingUser();
            $token = $uid !== null && $uid !== @RESCUE@
                ? ilMfaPolicyBridge::token($uid, '@EPOCH@') : null;
            if ($token === null) {
                ilMfaPolicyBridge::cancelPending();
            }""")
    return source


def recipe(rescue_uid, epoch):
    require(type(rescue_uid) is int and 0 <= rescue_uid <= 2147483647, 'Compte de secours invalide.')
    require(isinstance(epoch, str) and re.fullmatch(r'[0-9a-f]{64}', epoch), 'Génération invalide.')

    def transform(function):
        def apply(data):
            src = function(data.decode('utf-8'))
            src = replace_one(src, 'declare(strict_types=1);',
                              'declare(strict_types=1);\n\n/* ' + MARKER + ' */')
            src = src.replace('@RESCUE@', str(rescue_uid)).replace('@EPOCH@', epoch)
            require('@UID@' not in src and '@RESCUE@' not in src and '@EPOCH@' not in src,
                    'Paramètre de recette non résolu.')
            return src.encode('utf-8')
        return apply

    return [PatchSpec(path, *REFERENCES[path], transform(fn))
            for path, fn in [(SESSION, session), (PROVIDER, provider), (FRONTEND, frontend), (GUI, gui)]]
