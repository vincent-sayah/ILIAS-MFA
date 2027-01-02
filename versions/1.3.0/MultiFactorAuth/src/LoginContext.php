<?php

declare(strict_types=1);

namespace IliasMfa;

use InvalidArgumentException;

/**
 * Context constructed by the server, never from untrusted form account IDs.
 * Revision is a server-derived digest of the current credential/account state.
 * Epoch is an unpredictable identifier of the installed pilot policy.
 */
final class LoginContext
{
    public readonly string $sessionBinding;

    public function __construct(
        public readonly string $client,
        public readonly int $userId,
        string $sessionId,
        public readonly string $revision,
        public readonly string $epoch
    ) {
        if ($client === '' || strlen($client) > 255 || preg_match('//u', $client) !== 1 || $userId <= 0
            || $sessionId === '' || strlen($sessionId) > 256
            || !self::isDigest($revision) || !self::isDigest($epoch)) {
            throw new InvalidArgumentException('Invalid login context.');
        }
        $this->sessionBinding = hash('sha256', $sessionId);
    }

    private static function isDigest(string $value): bool
    {
        return preg_match('/\A[0-9a-f]{64}\z/', $value) === 1;
    }

    /** @return array{client: string, user_id: int, session: string, revision: string, epoch: string} */
    public function bindings(): array
    {
        return [
            'client' => $this->client,
            'user_id' => $this->userId,
            'session' => $this->sessionBinding,
            'revision' => $this->revision,
            'epoch' => $this->epoch,
        ];
    }
}
