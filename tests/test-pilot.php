<?php

declare(strict_types=1);

if (!defined('ILIAS_MFA_TEST_BOOTSTRAPPED')) {
    require __DIR__ . '/../vendor/autoload.php';
}

use IliasMfa\FactorStore;
use IliasMfa\PilotEnrollment;
use IliasMfa\SecretCipher;
use IliasMfa\TotpService;
use OTPHP\TOTP;
use OTPHP\InternalClock;

function pilotCheck(bool $ok, string $message): void
{
    if (!$ok) {
        throw new RuntimeException('ECHEC : ' . $message);
    }
    echo "OK : {$message}\n";
}

// In-memory adapter models the database contract without touching ILIAS.
$store = new class implements FactorStore {
    private array $rows = [];
    public function find(int $userId): ?array { return $this->rows[$userId] ?? null; }
    public function create(int $userId, string $ciphertext, int $counter, int $now): bool
    {
        if (isset($this->rows[$userId])) {
            return false;
        }
        $this->rows[$userId] = ['ciphertext' => $ciphertext, 'last_counter' => $counter, 'enrolled_at' => $now];
        return true;
    }
    public function consume(int $userId, string $ciphertext, int $previous, int $next): bool
    {
        $row = $this->find($userId);
        if ($row === null || $row['ciphertext'] !== $ciphertext || $row['last_counter'] !== $previous || $next <= $previous) {
            return false;
        }
        $this->rows[$userId]['last_counter'] = $next;
        return true;
    }
    public function remove(int $userId): void { unset($this->rows[$userId]); }
};

$totp = new TotpService();
$cipher = new SecretCipher(random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES));
$pilot = new PilotEnrollment($totp, $cipher, $store);
$t = 1234567890;
$client = 'client-test';
$userId = 123;
$pending = $pilot->begin($client, $userId, $t);
$secret = $pilot->revealPending($pending, $client, $userId, $t);
pilotCheck(TotpService::isValidSecret($secret), 'enrôlement temporaire');
pilotCheck(!str_contains(json_encode($pending, JSON_THROW_ON_ERROR), $secret), 'secret absent de la session en clair');
pilotCheck(!$pilot->isPendingValid($pending, 'other-client', $userId, $t), 'enrôlement lié au client');
pilotCheck(!$pilot->isPendingValid($pending, $client, $userId + 1, $t), 'enrôlement lié à l’utilisateur');
pilotCheck(!$pilot->isPendingValid($pending, $client, $userId, $t + PilotEnrollment::LIFETIME), 'expiration de l’enrôlement');
pilotCheck(!$pilot->confirm($pending, $client, $userId, 'invalid', $t) && $pending['attempts'] === 1, 'tentative incorrecte comptée');

$otp = TOTP::createFromSecret($secret, new InternalClock());
$code = $otp->at($t);
pilotCheck($pilot->confirm($pending, $client, $userId, $code, $t), 'confirmation TOTP');
$row = $store->find($userId);
pilotCheck($pending === [] && $row !== null, 'enrôlement terminé et enregistré');
pilotCheck($row['ciphertext'] !== $secret, 'base de données sans secret en clair');
pilotCheck(!$pilot->verify($client, $userId, $code, $t), 'rejeu du code de confirmation rejeté');

// Pick a subsequent distinct code, avoiding a rare random collision with
// another adjacent time step and ensuring a monotonically increasing counter.
$newTime = $t + 60;
$newCode = $otp->at($newTime);
while ($newCode === $otp->at($newTime + 30) || $newCode === $otp->at($newTime - 30)) {
    $newTime += 60;
    $newCode = $otp->at($newTime);
}
pilotCheck($pilot->verify($client, $userId, $newCode, $newTime), 'nouveau code valide consommé');
pilotCheck(!$pilot->verify($client, $userId, $newCode, $newTime), 'second usage du nouveau code rejeté');
pilotCheck(!$store->consume($userId, $row['ciphertext'], $row['last_counter'], $row['last_counter'] + 100), 'compare-and-set obsolète rejeté');
pilotCheck(!$store->create($userId, 'another-record', 0, $t), 'écrasement concurrent interdit');
$store->remove($userId);
pilotCheck(!$pilot->verify($client, $userId, $newCode, $newTime), 'facteur supprimé');

$pending = $pilot->begin($client, $userId, $t);
for ($i = 0; $i < PilotEnrollment::MAX_ATTEMPTS; $i++) {
    $pilot->confirm($pending, $client, $userId, 'invalid', $t);
}
pilotCheck(!$pilot->isPendingValid($pending, $client, $userId, $t), 'limite des tentatives d’enrôlement');

// Qualification account enrollment must be isolated from the earlier
// administrator's pilot factor, including during reset.
$operatorId = 501;
$targetId = 502;
$operatorPending = $pilot->begin($client, $operatorId, $t);
$operatorCode = TOTP::createFromSecret(
    $pilot->revealPending($operatorPending, $client, $operatorId, $t),
    new InternalClock()
)->at($t);
pilotCheck($pilot->confirm($operatorPending, $client, $operatorId, $operatorCode, $t),
    'facteur administrateur fictif enregistré');
$operatorRecord = $store->find($operatorId);
$targetPending = $pilot->begin($client, $targetId, $t);
$targetCode = TOTP::createFromSecret(
    $pilot->revealPending($targetPending, $client, $targetId, $t),
    new InternalClock()
)->at($t);
pilotCheck($pilot->confirm($targetPending, $client, $targetId, $targetCode, $t),
    'facteur distinct du compte de qualification enregistré');
pilotCheck($store->find($operatorId) === $operatorRecord && $store->find($targetId) !== $operatorRecord,
    'enrôlement du compte de qualification sans écrasement du facteur administrateur');
$store->remove($targetId);
pilotCheck($store->find($targetId) === null && $store->find($operatorId) === $operatorRecord,
    'réinitialisation du compte de qualification sans suppression du facteur administrateur');
echo "Tous les tests du pilote sont passés. Aucun compte ILIAS modifié.\n";
