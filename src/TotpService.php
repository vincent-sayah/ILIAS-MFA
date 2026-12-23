<?php

declare(strict_types=1);

namespace IliasMfa;

use DateTimeImmutable;
use InvalidArgumentException;
use OTPHP\TOTP;
use Psr\Clock\ClockInterface;

/**
 * Isolated TOTP domain service. Not yet connected to ILIAS.
 *
 * A matching counter is evidence of a correct code, NOT authorization.
 * The application must atomically consume it and enforce its own throttling,
 * challenge lifetime, session binding and account policy.
 */
final class TotpService
{
    public const PERIOD = 30;
    private ClockInterface $clock;

    public function __construct(?ClockInterface $clock = null)
    {
        $this->clock = $clock ?? new class implements ClockInterface {
            public function now(): DateTimeImmutable
            {
                return new DateTimeImmutable();
            }
        };
    }

    public function generateSecret(): string
    {
        return TOTP::generate($this->clock, 20)->getSecret();
    }

    public function provisioningUri(string $secret, string $issuer, string $label): string
    {
        if ($issuer === '' || $label === '') {
            throw new InvalidArgumentException('Issuer and label are required.');
        }
        return $this->otp($secret)
            ->withIssuer($issuer)
            ->withLabel($label)
            ->getProvisioningUri();
    }

    /**
     * Verify a six-digit code at the specified time, allowing one adjacent
     * time step on either side. Return the newest matching unused counter.
     * A database compare-and-set is still required to prevent concurrent replay.
     */
    public function matchCounter(
        string $secret,
        string $code,
        int $unixTime,
        ?int $lastAcceptedCounter = null
    ): ?int {
        if ($unixTime < 0 || $unixTime > PHP_INT_MAX - 2 * self::PERIOD
            || ($lastAcceptedCounter !== null && $lastAcceptedCounter < 0)) {
            throw new InvalidArgumentException('Invalid time or counter.');
        }
        if (preg_match('/\A[0-9]{6}\z/', $code) !== 1) {
            return null;
        }

        $otp = $this->otp($secret);
        $current = intdiv($unixTime, self::PERIOD);
        $match = null;
        foreach ([$current + 1, $current, $current - 1] as $counter) {
            if ($counter < 0 || ($lastAcceptedCounter !== null && $counter <= $lastAcceptedCounter)) {
                continue;
            }
            if (hash_equals($otp->at($counter * self::PERIOD), $code)) {
                $match ??= $counter;
            }
        }
        return $match;
    }

    public static function isValidSecret(string $secret): bool
    {
        // 20 random bytes encoded in unpadded RFC 4648 Base32.
        return preg_match('/\A[A-Z2-7]{32}\z/', $secret) === 1;
    }

    private function otp(string $secret): TOTP
    {
        if (!self::isValidSecret($secret)) {
            throw new InvalidArgumentException('Invalid TOTP secret format.');
        }
        return TOTP::createFromSecret($secret, $this->clock)
            ->withPeriod(self::PERIOD)
            ->withDigits(6)
            ->withDigest('sha1');
    }
}
