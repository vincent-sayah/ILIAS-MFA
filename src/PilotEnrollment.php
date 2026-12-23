<?php

declare(strict_types=1);

namespace IliasMfa;

use RuntimeException;

/**
 * Enrollment and verification of a development factor, not ILIAS login.
 * The pending secret is encrypted even when the caller stores it in a session.
 */
final class PilotEnrollment
{
    public const LIFETIME = 300;
    public const MAX_ATTEMPTS = 5;

    public function __construct(
        private readonly TotpService $totp,
        private readonly SecretCipher $cipher,
        private readonly FactorStore $store
    ) {
    }

    /** @return array{instance: string, user_id: int, ciphertext: string, expires: int, attempts: int} */
    public function begin(string $instance, int $userId, int $now): array
    {
        if ($this->store->find($userId) !== null) {
            throw new RuntimeException('Factor already enrolled.');
        }
        return [
            'instance' => $instance,
            'user_id' => $userId,
            'ciphertext' => $this->cipher->encrypt($this->totp->generateSecret(), $instance, $userId),
            'expires' => $now + self::LIFETIME,
            'attempts' => 0,
        ];
    }

    public function isPendingValid(array $pending, string $instance, int $userId, int $now): bool
    {
        return ($pending['instance'] ?? null) === $instance
            && ($pending['user_id'] ?? null) === $userId
            && is_string($pending['ciphertext'] ?? null)
            && is_int($pending['expires'] ?? null)
            && $pending['expires'] > $now
            && is_int($pending['attempts'] ?? null)
            && $pending['attempts'] >= 0
            && $pending['attempts'] < self::MAX_ATTEMPTS;
    }

    public function revealPending(array $pending, string $instance, int $userId, int $now): string
    {
        if (!$this->isPendingValid($pending, $instance, $userId, $now)) {
            throw new RuntimeException('Invalid or expired enrollment.');
        }
        return $this->cipher->decrypt($pending['ciphertext'], $instance, $userId);
    }

    /**
     * Verify possession and persist the encrypted factor and consumed counter.
     * A failed attempt consumes a try even when the submitted code is malformed.
     */
    public function confirm(array &$pending, string $instance, int $userId, string $code, int $now): bool
    {
        if (!$this->isPendingValid($pending, $instance, $userId, $now)
            || $this->store->find($userId) !== null) {
            return false;
        }
        $secret = $this->revealPending($pending, $instance, $userId, $now);
        $pending['attempts']++;
        $counter = $this->totp->matchCounter($secret, $code, $now);
        if ($counter === null || !$this->store->create($userId, $pending['ciphertext'], $counter, $now)) {
            return false;
        }
        $pending = [];
        return true;
    }

    public function verify(string $instance, int $userId, string $code, int $now): bool
    {
        $record = $this->store->find($userId);
        if ($record === null) {
            return false;
        }
        $secret = $this->cipher->decrypt($record['ciphertext'], $instance, $userId);
        $counter = $this->totp->matchCounter($secret, $code, $now, $record['last_counter']);
        return $counter !== null && $this->store->consume(
            $userId, $record['ciphertext'], $record['last_counter'], $counter
        );
    }
}
