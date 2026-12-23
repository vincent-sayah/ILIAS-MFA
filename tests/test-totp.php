<?php

declare(strict_types=1);

if (!defined('ILIAS_MFA_TEST_BOOTSTRAPPED')) {
    require __DIR__ . '/../vendor/autoload.php';
}

use IliasMfa\SecretCipher;
use IliasMfa\TotpService;

function check(bool $result, string $message): void
{
    if (!$result) {
        throw new RuntimeException('ECHEC : ' . $message);
    }
    echo "OK : {$message}\n";
}

function rejects(callable $action, string $message): void
{
    try {
        $action();
    } catch (RuntimeException | InvalidArgumentException) {
        check(true, $message);
        return;
    }
    check(false, $message);
}

$totp = new TotpService();
// Public RFC 6238 Appendix B SHA-1 test key, never for a real deployment.
$testSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
$vectors = [
    59 => '287082',
    1111111109 => '081804',
    1111111111 => '050471',
    1234567890 => '005924',
    2000000000 => '279037',
    20000000000 => '353130',
];
foreach ($vectors as $time => $code) {
    check($totp->matchCounter($testSecret, $code, $time) === intdiv($time, 30), "vecteur RFC 6238 @ {$time}");
}
check($totp->matchCounter($testSecret, '287082', 60) === 1, 'fenêtre précédente');
check($totp->matchCounter($testSecret, '287082', 90) === null, 'code hors fenêtre');
check($totp->matchCounter($testSecret, '287082', 59, 1) === null, 'compteur déjà consommé');
check($totp->matchCounter($testSecret, '28708', 59) === null, 'code trop court');
check($totp->matchCounter($testSecret, '28708x', 59) === null, 'code non numérique');
check($totp->matchCounter($testSecret, '999999', 59) === null, 'code incorrect');
rejects(fn() => $totp->matchCounter('INVALID', '123456', 59), 'secret invalide');
$secret = $totp->generateSecret();
check(TotpService::isValidSecret($secret), 'génération d’un secret aléatoire Base32 de 160 bits');
check(str_starts_with($totp->provisioningUri($secret, 'ILIAS', 'test'), 'otpauth://totp/'), 'URI de provisionnement locale');

$key = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES);
$cipher = new SecretCipher($key);
$encoded = $cipher->encrypt($secret, 'instance-test', 123);
check($cipher->decrypt($encoded, 'instance-test', 123) === $secret, 'chiffrement/déchiffrement');
check($cipher->encrypt($secret, 'instance-test', 123) !== $encoded, 'nonce unique');
rejects(fn() => $cipher->decrypt($encoded, 'instance-test', 124), 'autre utilisateur rejeté');
rejects(fn() => $cipher->decrypt($encoded, 'instance-autre', 123), 'autre instance rejetée');
$wrongKey = new SecretCipher(random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES));
rejects(fn() => $wrongKey->decrypt($encoded, 'instance-test', 123), 'mauvaise clé rejetée');
$raw = base64_decode(substr($encoded, 3), true);
$raw[30] = chr(ord($raw[30]) ^ 1);
rejects(fn() => $cipher->decrypt('v1:' . base64_encode($raw), 'instance-test', 123), 'altération rejetée');
rejects(fn() => $cipher->decrypt('v0:invalid', 'instance-test', 123), 'version inconnue rejetée');
echo "Tous les tests du module isolé sont passés. Aucun compte ILIAS modifié.\n";
