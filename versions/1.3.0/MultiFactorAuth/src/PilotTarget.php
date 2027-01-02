<?php

declare(strict_types=1);

namespace IliasMfa;

use RuntimeException;

/**
 * An explicitly provisioned, non-administrative test account. This is only
 * an enrollment selector, not an authentication policy.
 */
final class PilotTarget
{
    private function __construct(
        public readonly int $userId,
        public readonly string $login
    ) {
    }

    public static function parse(string $value): self
    {
        if (preg_match('/\A([1-9][0-9]{0,9})\t([A-Za-z0-9._-]{1,64})\n\z/', $value, $match) !== 1
            || (int) $match[1] > 2147483647) {
            throw new RuntimeException('Invalid pilot target configuration.');
        }
        return new self((int) $match[1], $match[2]);
    }

    public static function load(string $path): self
    {
        // The maintenance account, not PHP-FPM, controls target selection.
        $parent = @lstat(dirname($path));
        $file = @lstat($path);
        if (!is_array($parent) || ($parent['mode'] & 0170000) !== 0040000
            || $parent['uid'] !== 0 || ($parent['mode'] & 0022) !== 0
            || !is_array($file) || ($file['mode'] & 0170000) !== 0100000
            || $file['uid'] !== 0 || ($file['mode'] & 0037) !== 0
            || $file['nlink'] !== 1 || $file['size'] > 128) {
            throw new RuntimeException('Untrusted pilot target configuration.');
        }
        $value = @file_get_contents($path, false, null, 0, 129);
        if (!is_string($value)) {
            throw new RuntimeException('Unreadable pilot target configuration.');
        }
        return self::parse($value);
    }

    public function isEligible(
        int $operatorId,
        int $anonymousId,
        string $actualLogin,
        bool $active,
        bool $usesLocalAuthentication,
        bool $systemAdministrator
    ): bool {
        return $operatorId > 0
            && $this->userId !== $operatorId
            && $this->userId !== $anonymousId
            && hash_equals($this->login, $actualLogin)
            && $active
            && $usesLocalAuthentication
            && !$systemAdministrator;
    }
}
