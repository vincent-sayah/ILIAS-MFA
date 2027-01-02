<?php

declare(strict_types=1);

namespace IliasMfa;

use BaconQrCode\Common\ErrorCorrectionLevel;
use BaconQrCode\Renderer\GDLibRenderer;
use BaconQrCode\Writer;
use InvalidArgumentException;
use RuntimeException;

/**
 * Local QR provisioning for a pending development enrollment.
 * The PNG encodes the secret and must be treated as confidential.
 * No external API, filesystem write, or HTTP endpoint is involved.
 */
final class ProvisioningQr
{
    public const SIZE = 320;
    public const ISSUER = 'ILIAS MFA test';

    public function __construct(private readonly TotpService $totp)
    {
    }

    public function uri(string $secret, string $instance, int $userId): string
    {
        if ($instance === '' || $userId <= 0) {
            throw new InvalidArgumentException('Invalid enrollment scope.');
        }
        // Keep the label bounded and ASCII; no login, email or request URL.
        $client = substr(preg_replace('/[^A-Za-z0-9._-]/', '-', $instance), 0, 32);
        $label = 'test-' . $userId . '@' . $client . '-' . substr(hash('sha256', $instance), 0, 8);

        return $this->totp->provisioningUri($secret, self::ISSUER, $label);
    }

    public function dataUri(string $secret, string $instance, int $userId): string
    {
        $uri = $this->uri($secret, $instance, $userId);
        $writer = new Writer(new GDLibRenderer(self::SIZE, 4, 'png'));
        $png = $writer->writeString($uri, 'UTF-8', ErrorCorrectionLevel::M());
        if (!str_starts_with($png, "\x89PNG\r\n\x1a\n")) {
            throw new RuntimeException('Local QR rendering failed.');
        }

        return 'data:image/png;base64,' . base64_encode($png);
    }
}
