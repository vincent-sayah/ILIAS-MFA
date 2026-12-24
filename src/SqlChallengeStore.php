<?php

declare(strict_types=1);

namespace IliasMfa;

use Closure;
use RuntimeException;

/**
 * One outstanding challenge per local account. A random lease is atomically
 * replaced BEFORE attempting a code. ILIAS' database session handler need not
 * serialize concurrent requests. State contains no password, OTP or TOTP secret.
 */
final class SqlChallengeStore
{
    public const TABLE = 'auth_authhk_mfa10_login_chal';

    /** @param Closure(string,array,array):?array $read
     *  @param Closure(string,array,array):int $write */
    public function __construct(private readonly Closure $read, private readonly Closure $write)
    {
    }

    private function encode(array $state): string
    {
        $json = json_encode($state, JSON_THROW_ON_ERROR);
        if (strlen($json) > 2048) {
            throw new RuntimeException('Challenge exceeds storage limit.');
        }
        // ASCII, with exact comparisons independent of database collation.
        return $json;
    }

    public function start(LoginContext $ctx, array $state): void
    {
        ($this->write)(
            'INSERT INTO ' . self::TABLE . ' (usr_id, session_binding, lease, state_blob) VALUES (%s, %s, %s, %s)'
            . ' ON DUPLICATE KEY UPDATE session_binding = VALUES(session_binding), lease = VALUES(lease), state_blob = VALUES(state_blob)',
            ['integer', 'text', 'text', 'text'],
            [$ctx->userId, $ctx->sessionBinding, bin2hex(random_bytes(32)), $this->encode($state)]
        );
    }

    public function read(LoginContext $ctx): ?array
    {
        $row = ($this->read)(
            'SELECT lease, state_blob FROM ' . self::TABLE . ' WHERE usr_id = %s AND session_binding = %s',
            ['integer', 'text'], [$ctx->userId, $ctx->sessionBinding]
        );
        if (!is_array($row) || ($row['state_blob'] ?? '') === '') {
            return null;
        }
        $lease = $row['lease'] ?? null;
        $state = json_decode((string) $row['state_blob'], true, 16, JSON_THROW_ON_ERROR);
        if (!is_string($lease) || preg_match('/\A[0-9a-f]{64}\z/', $lease) !== 1 || !is_array($state)) {
            throw new RuntimeException('Invalid challenge record.');
        }
        return ['lease' => $lease, 'state' => $state];
    }

    public function claim(LoginContext $ctx, string $oldLease): ?string
    {
        $claim = bin2hex(random_bytes(32));
        $count = ($this->write)(
            'UPDATE ' . self::TABLE . ' SET lease = %s, state_blob = %s WHERE usr_id = %s AND session_binding = %s AND lease = %s',
            ['text', 'text', 'integer', 'text', 'text'],
            [$claim, '', $ctx->userId, $ctx->sessionBinding, $oldLease]
        );
        return $count === 1 ? $claim : null;
    }

    /** Replace a claim with the next attempt's state, or delete it on completion.
     *  A late response cannot overwrite a newer first-factor login. */
    public function finish(LoginContext $ctx, string $claim, array $state): bool
    {
        if ($state === []) {
            $count = ($this->write)(
                'DELETE FROM ' . self::TABLE . ' WHERE usr_id = %s AND session_binding = %s AND lease = %s',
                ['integer', 'text', 'text'], [$ctx->userId, $ctx->sessionBinding, $claim]
            );
        } else {
            $count = ($this->write)(
                'UPDATE ' . self::TABLE . ' SET state_blob = %s, lease = %s WHERE usr_id = %s AND session_binding = %s AND lease = %s',
                ['text', 'text', 'integer', 'text', 'text'],
                [$this->encode($state), bin2hex(random_bytes(32)), $ctx->userId, $ctx->sessionBinding, $claim]
            );
        }
        return $count === 1;
    }

    public function cancel(int $userId, string $sessionId): void
    {
        if ($sessionId !== '') {
            ($this->write)(
                'DELETE FROM ' . self::TABLE . ' WHERE usr_id = %s AND session_binding = %s',
                ['integer', 'text'], [$userId, hash('sha256', $sessionId)]
            );
        }
    }
}
