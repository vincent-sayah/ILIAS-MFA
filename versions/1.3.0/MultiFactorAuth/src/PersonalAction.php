<?php

declare(strict_types=1);

namespace IliasMfa;

/** One-use form state bound to the current native account, session and recipe. */
final class PersonalAction
{
    public const TTL = 300;

    /** User opt-in is allowed after an administrator disables the policy.
     * A factor without a policy is inconsistent and must not be repaired here.
     * Required, setup-authorized and TOTP-only policies cannot be overridden. */
    public static function canEnable(?array $policy, bool $enrolled): bool
    {
        if ($policy === null) return !$enrolled;
        return ($policy['required'] ?? null) === false
            && ($policy['setup'] ?? null) === false
            && ($policy['totp_only'] ?? null) === false;
    }

    /** Do not use a curly-brace quantifier in HTML emitted into ILIAS templates.
     * The runtime still validates the six ASCII digits on the server. */
    public static function codeFieldAttributes(): string
    {
        return 'autocomplete="one-time-code" inputmode="numeric" minlength="6" maxlength="6" pattern="'
            . str_repeat('[0-9]', 6) . '"';
    }

    public static function issue(string $client, int $uid, string $session, string $epoch, string $revision, int $now): array
    {
        return ['client'=>$client,'uid'=>$uid,'session'=>hash('sha256',$session),'epoch'=>$epoch,
            'revision'=>$revision,'issued'=>$now,'token'=>bin2hex(random_bytes(32))];
    }

    public static function consume(mixed $state, string $client, int $uid, string $session,
        string $epoch, string $revision, int $now, mixed $token, mixed $submittedRevision): bool
    {
        return $uid > 0 && $session !== '' && $client !== '' && is_array($state)
            && ($state['client'] ?? null) === $client && ($state['uid'] ?? null) === $uid
            && ($state['session'] ?? null) === hash('sha256',$session)
            && ($state['epoch'] ?? null) === $epoch && ($state['revision'] ?? null) === $revision
            && is_int($state['issued'] ?? null) && $state['issued'] <= $now && $state['issued'] > $now-self::TTL
            && is_string($token) && is_string($state['token'] ?? null)
            && is_string($submittedRevision) && hash_equals($revision,$submittedRevision)
            && hash_equals($state['token'],$token);
    }
}
