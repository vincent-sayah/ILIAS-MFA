<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit(1);
}
if (!defined('ILIAS_MFA_TEST_BOOTSTRAPPED')) {
    require __DIR__ . '/../vendor/autoload.php';
}

use IliasMfa\ProvisioningQr;
use IliasMfa\TotpService;

function checkQr(bool $result, string $message): void
{
    if (!$result) {
        throw new RuntimeException('ECHEC QR : ' . $message);
    }
    echo "OK QR : {$message}\n";
}

$qr = new ProvisioningQr(new TotpService());
// Public RFC 6238 test secret, never a real enrollment.
$secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
$uri = $qr->uri($secret, 'client test/<é>&', 123);
$parts = parse_url($uri);
parse_str($parts['query'] ?? '', $params);
checkQr(($parts['scheme'] ?? '') === 'otpauth' && ($parts['host'] ?? '') === 'totp', 'URI TOTP locale');
checkQr(($params['secret'] ?? null) === $secret && ($params['issuer'] ?? null) === ProvisioningQr::ISSUER, 'secret et émetteur exacts');
checkQr(strcasecmp((string) ($params['algorithm'] ?? 'SHA1'), 'SHA1') === 0
    && (int) ($params['digits'] ?? 6) === 6 && (int) ($params['period'] ?? 30) === 30, 'paramètres TOTP compatibles');
checkQr(str_contains(rawurldecode($parts['path'] ?? ''), 'test-123@'), 'libellé du compte de test');
checkQr($qr->uri($secret, 'autre-client', 123) !== $uri && $qr->uri($secret, 'client test/<é>&', 124) !== $uri, 'libellé par compte et client');
try {
    $qr->dataUri('INVALID', 'client-test', 123);
    throw new LogicException('Le secret invalide a été accepté.');
} catch (InvalidArgumentException $expected) {
    checkQr(true, 'secret invalide rejeté');
}

$data = $qr->dataUri($secret, 'client test/<é>&', 123);
$prefix = 'data:image/png;base64,';
checkQr(str_starts_with($data, $prefix), 'image PNG incorporée sans URL externe');
$png = base64_decode(substr($data, strlen($prefix)), true);
checkQr(is_string($png) && str_starts_with($png, "\x89PNG\r\n\x1a\n"), 'signature PNG valide');
$size = getimagesizefromstring($png);
checkQr(is_array($size) && $size[0] === 320 && $size[1] === 320 && $size[2] === IMAGETYPE_PNG, 'dimension 320 x 320');
$img = imagecreatefromstring($png);
checkQr($img instanceof GdImage, 'PNG lisible par GD');
$corner = imagecolorsforindex($img, imagecolorat($img, 0, 0));
checkQr($corner['red'] === 255 && $corner['green'] === 255 && $corner['blue'] === 255, 'zone blanche extérieure');
checkQr($qr->dataUri(str_repeat('A', 32), 'client test/<é>&', 123) !== $data, 'changement du secret : QR différent');
echo "Tous les contrôles QR locaux sont passés. La lecture par une application Authenticator reste à qualifier.\n";
