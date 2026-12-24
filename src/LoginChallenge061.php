<?php

declare(strict_types=1);

namespace IliasMfa;

use Closure;
use Throwable;

/**
 * Isolated pre-authentication state machine. This does not authenticate
 * ILIAS users or write an authenticated session. Caller must have verified
 * the native password, re-read the account, and serialise access to state.
 */
final class LoginChallenge061
{
    public const LIFETIME = 180;
    public const MAX_ATTEMPTS = 5;

    /**
     * @param Closure(string,int,string,int):bool $verifyTotp Atomic TOTP
     * verification and consumption, scoped to the current client and user.
     */
    public function __construct(
        private readonly LoginAttemptLimiter $limiter,
        private readonly Closure $verifyTotp
    ) {
    }

    /** Never pass a password into this method or save it alongside the state. */
    public function begin(LoginContext $context, int $now): array
    {
        if ($now < 0 || $now > PHP_INT_MAX - self::LIFETIME) {
            throw new \InvalidArgumentException('Invalid challenge time.');
        }
        return $context->bindings() + [
            'issued' => $now,
            'expires' => $now + self::LIFETIME,
            'attempts' => 0,
            'csrf' => bin2hex(random_bytes(32)),
        ];
    }

    public function isPending(array $state, LoginContext $context, int $now): bool
    {
        $binding = $context->bindings();
        foreach ($binding as $name => $value) {
            if (($state[$name] ?? null) !== $value) {
                return false;
            }
        }
        return is_int($state['issued'] ?? null)
            && $state['issued'] >= 0
            && $state['issued'] <= PHP_INT_MAX - self::LIFETIME
            && is_int($state['expires'] ?? null)
            && $state['expires'] === $state['issued'] + self::LIFETIME
            && $state['issued'] <= $now && $now < $state['expires']
            && is_int($state['attempts'] ?? null)
            && $state['attempts'] >= 0 && $state['attempts'] < self::MAX_ATTEMPTS
            && is_string($state['csrf'] ?? null)
            && preg_match('/\A[0-9a-f]{64}\z/', $state['csrf']) === 1;
    }

    /**
     * Every well-bound POST with a valid token consumes an account-level
     * attempt before comparing a TOTP. Successful verification destroys the
     * challenge; failures rotate the form token. The request handler must
     * store the mutated state under the PHP session's exclusive lock, and
     * only finish native login after this method returns true.
     */
    public function submit(
        array &$state,
        LoginContext $context,
        string $csrf,
        string $code,
        int $now
    ): bool {
        if (!$this->isPending($state, $context, $now)) {
            $state = [];
            return false;
        }
        if (!hash_equals($state['csrf'], $csrf)) {
            // A cross-site or stale form can neither check a code nor reserve
            // an account attempt.
            return false;
        }
        try {
            $state['attempts']++;
            $state['csrf'] = bin2hex(random_bytes(32));
            if (!$this->limiter->reserve($context->client, $context->userId, $now)) {
                $state = [];
                return false;
            }
            // Malformed inputs also spend a reserved attempt.
            if (preg_match('/\A(?:[0-9]{6}|[0-9a-f]{32})\z/', $code) === 1
                && ($this->verifyTotp)($context->client, $context->userId, $code, $now)) {
                $state = [];
                return true;
            }
            if ($state['attempts'] >= self::MAX_ATTEMPTS) {
                $state = [];
            }
        } catch (Throwable $exception) {
            // No fallback to a password-only login if storage, crypto, the
            // verifier or randomness is unavailable.
            $state = [];
        }
        return false;
    }
}
