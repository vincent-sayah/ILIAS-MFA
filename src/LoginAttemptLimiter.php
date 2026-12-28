<?php

declare(strict_types=1);

namespace IliasMfa;

/**
 * Production storage must reserve an attempt atomically (before checking
 * the OTP) for the account across all its sessions. Implementations must not
 * reset on challenge creation. Legacy fixed-window limiters retain all attempts;
 * the 0.7.1 gate may reset only after committed verification, while holding
 * the per-account lock. Exceptions fail closed.
 * The client ID namespaces storage in test doubles; ILIAS databases are
 * already per client.
 */
interface LoginAttemptLimiter
{
    public function reserve(string $client, int $userId, int $now): bool;
}
