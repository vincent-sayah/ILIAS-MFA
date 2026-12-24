<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit(2);
}
foreach (['LoginContext', 'LoginAttemptLimiter', 'LoginChallenge', 'LoginSessionProof', 'SqlLoginAttemptLimiter'] as $name) {
    require_once __DIR__ . '/../src/' . $name . '.php';
}

use IliasMfa\LoginAttemptLimiter;
use IliasMfa\LoginChallenge;
use IliasMfa\LoginContext;
use IliasMfa\LoginSessionProof;
use IliasMfa\SqlLoginAttemptLimiter;

function challengeCheck(bool $ok, string $test): void
{
    if (!$ok) {
        throw new RuntimeException('ECHEC connexion : ' . $test);
    }
    echo "OK connexion : {$test}\n";
}

final class FixtureLimiter implements LoginAttemptLimiter
{
    public array $attempts = [];
    public bool $unavailable = false;

    public function reserve(string $client, int $userId, int $now): bool
    {
        if ($this->unavailable) {
            throw new RuntimeException('Database unavailable');
        }
        $key = $client . ':' . $userId;
        $row = $this->attempts[$key] ?? [$now, 0];
        if ($now < $row[0]) {
            return false;
        }
        if ($now - $row[0] >= 300) {
            $row = [$now, 0];
        }
        if ($row[1] >= 5) {
            return false;
        }
        $row[1]++;
        $this->attempts[$key] = $row;
        return true;
    }
}

$time = 1234567890;
$revision = hash('sha256', 'fixture revision');
$epoch = hash('sha256', 'fixture policy');
$context = new LoginContext('fixture', 100, 'fixture-session-a', $revision, $epoch);
$variants = [
    'autre client' => new LoginContext('other', 100, 'fixture-session-a', $revision, $epoch),
    'autre utilisateur' => new LoginContext('fixture', 101, 'fixture-session-a', $revision, $epoch),
    'autre session' => new LoginContext('fixture', 100, 'fixture-session-b', $revision, $epoch),
    'mot de passe ou état du compte modifié' => new LoginContext('fixture', 100, 'fixture-session-a', hash('sha256', 'other revision'), $epoch),
    'politique modifiée' => new LoginContext('fixture', 100, 'fixture-session-a', $revision, hash('sha256', 'other policy')),
];

$limiter = new FixtureLimiter();
$verifications = 0;
$used = false;
$verifier = static function (string $client, int $userId, string $code, int $now) use (&$verifications, &$used): bool {
    $verifications++;
    if ($client !== 'fixture' || $userId !== 100 || $code !== '123456' || $used) {
        return false;
    }
    $used = true;
    return true;
};
$challenge = new LoginChallenge($limiter, $verifier);
$state = $challenge->begin($context, $time);
challengeCheck($challenge->isPending($state, $context, $time), 'défi initial valide');
challengeCheck(!str_contains(json_encode($state, JSON_THROW_ON_ERROR), 'fixture-session-a'), 'identifiant de session non stocké en clair dans le défi');
foreach ($variants as $label => $variant) {
    $copy = $state;
    challengeCheck(!$challenge->submit($copy, $variant, $state['csrf'], '123456', $time)
        && $copy === [], $label . ' refusé');
}
$copy = $state;
challengeCheck(!$challenge->submit($copy, $context, $state['csrf'], '123456', $time + LoginChallenge::LIFETIME)
    && $copy === [], 'défi expiré refusé');
$copy = $state;
challengeCheck(!$challenge->submit($copy, $context, $state['csrf'], '123456', $time - 1)
    && $copy === [], 'horloge antérieure à la création refusée');
$copy = $state;
$copy['expires']++;
challengeCheck(!$challenge->submit($copy, $context, $state['csrf'], '123456', $time), 'expiration incohérente refusée');
challengeCheck(!$challenge->submit($state, $context, str_repeat('0', 64), '123456', $time)
    && $limiter->attempts === [] && $verifications === 0, 'CSRF invalide sans consommation');
$oldToken = $state['csrf'];
challengeCheck(!$challenge->submit($state, $context, $oldToken, 'not-a-code', $time)
    && $state['attempts'] === 1 && $state['csrf'] !== $oldToken
    && $verifications === 0, 'code malformé compté, jeton renouvelé');
challengeCheck(!$challenge->submit($state, $context, $oldToken, '123456', $time)
    && $state['attempts'] === 1, 'rejeu du formulaire refusé');
$second = $challenge->begin($context, $time);
$secondToken = $second['csrf'];
challengeCheck($challenge->submit($state, $context, $state['csrf'], '123456', $time)
    && $state === [], 'TOTP valide et défi consommé');
challengeCheck(!$challenge->submit($state, $context, $oldToken, '123456', $time), 'défi consommé inutilisable');
challengeCheck(!$challenge->submit($second, $context, $secondToken, '123456', $time), 'code consommé non réutilisable dans un autre défi');

$limiter = new FixtureLimiter();
$challenge = new LoginChallenge($limiter, static fn(): bool => false);
for ($i = 0; $i < LoginChallenge::MAX_ATTEMPTS; $i++) {
    // Each try uses a fresh session/challenge; the account budget persists.
    $ctx = new LoginContext('fixture', 100, 'session-' . $i, $revision, $epoch);
    $s = $challenge->begin($ctx, $time);
    challengeCheck(!$challenge->submit($s, $ctx, $s['csrf'], '000001', $time), 'essai invalide réservé');
}
$state = $challenge->begin($context, $time);
challengeCheck(!$challenge->submit($state, $context, $state['csrf'], '000001', $time)
    && $state === [], 'limite commune aux sessions, même avec nouveau défi');
$other = new LoginContext('fixture', 101, 'other-session', $revision, $epoch);
$state = $challenge->begin($other, $time);
challengeCheck(!$challenge->submit($state, $other, $state['csrf'], '000001', $time)
    && $state['attempts'] === 1, 'autre compte non bloqué par le budget');
$state = $challenge->begin($context, $time + 300);
challengeCheck(!$challenge->submit($state, $context, $state['csrf'], '000001', $time + 300)
    && $state['attempts'] === 1, 'nouvelle fenêtre après temporisation');
$limiter->unavailable = true;
$state = $challenge->begin($context, $time);
challengeCheck(!$challenge->submit($state, $context, $state['csrf'], '123456', $time)
    && $state === [], 'stockage indisponible : refus sans repli');
$limiter->unavailable = false;
$throws = new LoginChallenge($limiter, static function (): bool {
    throw new RuntimeException('TOTP unavailable');
});
$state = $throws->begin($context, $time + 300);
challengeCheck(!$throws->submit($state, $context, $state['csrf'], '123456', $time + 300)
    && $state === [], 'service TOTP indisponible : refus sans repli');

// Check that the proof can be accepted only by the regenerated session.
$key = random_bytes(32);
$proofService = new LoginSessionProof($key);
$new = new LoginContext('fixture', 100, 'regenerated-session', $revision, $epoch);
$proof = $proofService->issue($new, $time);
challengeCheck($proofService->verify($proof, $new, $time), 'preuve associée à la session régénérée');
challengeCheck(!$proofService->verify($proof, $context, $time), 'preuve non transférable à la session précédente');
foreach ($variants as $label => $variant) {
    $changed = $variant->bindings();
    $ctx = new LoginContext($changed['client'], $changed['user_id'], 'regenerated-session',
        $changed['revision'], $changed['epoch']);
    if ($ctx->bindings() !== $new->bindings()) {
        challengeCheck(!$proofService->verify($proof, $ctx, $time), 'preuve refusée : ' . $label);
    }
}
challengeCheck(!$proofService->verify([], $new, $time), 'session ancienne dépourvue de preuve refusée');
$corrupt = $proof;
$corrupt['issued']--;
challengeCheck(!$proofService->verify($corrupt, $new, $time), 'preuve altérée refusée');
challengeCheck(!$proofService->verify($proof, $new, $time - 1), 'preuve émise dans le futur refusée');
challengeCheck(!(new LoginSessionProof(random_bytes(32)))->verify($proof, $new, $time), 'mauvaise clé refusée');

// Test the SQL adapter contract; the actual database race will be qualified
// against MariaDB with a real temporary table before activation.
$sqlCalls = [];
$sqlLimiter = new SqlLoginAttemptLimiter('fixture', static function ($sql, $types, $values) use (&$sqlCalls) {
    $sqlCalls[] = [$sql, $types, $values];
    return 1;
});
challengeCheck(!$sqlLimiter->reserve('other', 100, $time) && $sqlCalls === [], 'adaptateur SQL limité au client');
challengeCheck($sqlLimiter->reserve('fixture', 100, $time) && count($sqlCalls) === 2, 'réservation SQL en deux opérations');
challengeCheck(str_contains($sqlCalls[1][0], 'attempts < %s') && $sqlCalls[1][2] === [
    $time - 300, $time - 300, $time, 100, $time, $time - 300, 5
], 'UPDATE conditionnel atomique et paramètres typés');
$noRows = new SqlLoginAttemptLimiter('fixture', static fn(): int => 0);
challengeCheck(!$noRows->reserve('fixture', 100, $time), 'aucune ligne réservée : refus');

echo "Qualification isolée du défi terminée. Aucun compte ILIAS modifié, aucune session créée.\n";
