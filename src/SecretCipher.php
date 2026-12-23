<?php

declare(strict_types=1);

namespace IliasMfa;

use InvalidArgumentException;
use RuntimeException;

/**
 * Encryption of TOTP secrets at rest using authenticated libsodium encryption.
 * The caller must supply a securely provisioned deployment key from outside DB.
 * No key persistence or ILIAS integration is implemented in this version.
 */
final class SecretCipher
{
    public function __construct(private readonly string $key)
    {
        if (strlen($key) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) {
            throw new InvalidArgumentException('Invalid encryption key length.');
        }
    }

    public function encrypt(string $secret, string $instance, int $userId): string
    {
        if (!TotpService::isValidSecret($secret)) {
            throw new InvalidArgumentException('Invalid TOTP secret format.');
        }
        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        $ciphertext = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
            $secret, $this->context($instance, $userId), $nonce, $this->key
        );
        return 'v1:' . base64_encode($nonce . $ciphertext);
    }

    public function decrypt(string $encoded, string $instance, int $userId): string
    {
        $nonceLength = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        $tagLength = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES;
        if (!str_starts_with($encoded, 'v1:')) {
            throw new RuntimeException('Invalid encrypted TOTP record.');
        }
        $raw = base64_decode(substr($encoded, 3), true);
        if ($raw === false || strlen($raw) !== $nonceLength + 32 + $tagLength
            || base64_encode($raw) !== substr($encoded, 3)) {
            throw new RuntimeException('Invalid encrypted TOTP record.');
        }
        $secret = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
            substr($raw, $nonceLength),
            $this->context($instance, $userId),
            substr($raw, 0, $nonceLength),
            $this->key
        );
        if ($secret === false || !TotpService::isValidSecret($secret)) {
            throw new RuntimeException('Unable to authenticate encrypted TOTP record.');
        }
        return $secret;
    }

    private function context(string $instance, int $userId): string
    {
        if ($instance === '' || $userId <= 0) {
            throw new InvalidArgumentException('Invalid encryption context.');
        }
        return "ILIAS-MFA:TOTP:v1:" . json_encode([$instance, $userId], JSON_THROW_ON_ERROR);
    }
}
