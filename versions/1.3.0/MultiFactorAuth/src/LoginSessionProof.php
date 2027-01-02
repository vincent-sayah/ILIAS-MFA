<?php

declare(strict_types=1);

namespace IliasMfa;

use InvalidArgumentException;

/**
 * Proof generated only after successful challenge and native account checks,
 * bound to the NEW session ID after native regeneration. Not an alternative
 * authenticator; native session validity/expiry must also be enforced.
 */
final class LoginSessionProof
{
    public function __construct(private readonly string $key)
    {
        if (strlen($key) !== 32) {
            throw new InvalidArgumentException('Invalid session proof key.');
        }
    }

    private function mac(LoginContext $context, int $issued): string
    {
        return hash_hmac(
            'sha256',
            'ILIAS-MFA/LOGIN-PROOF/v1:' . json_encode(
                [$context->bindings(), $issued],
                JSON_THROW_ON_ERROR
            ),
            $this->key
        );
    }

    public function issue(LoginContext $context, int $now): array
    {
        if ($now < 0) {
            throw new InvalidArgumentException('Invalid proof time.');
        }
        return ['issued' => $now, 'mac' => $this->mac($context, $now)];
    }

    public function verify(array $proof, LoginContext $context, int $now): bool
    {
        return is_int($proof['issued'] ?? null)
            && $proof['issued'] >= 0
            && $proof['issued'] <= $now
            && is_string($proof['mac'] ?? null)
            && hash_equals($this->mac($context, $proof['issued']), $proof['mac']);
    }
}
