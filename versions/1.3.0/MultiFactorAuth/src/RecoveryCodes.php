<?php

declare(strict_types=1);

namespace IliasMfa;

use RuntimeException;

/** High-entropy single-use codes; only keyed hashes are persisted. */
final class RecoveryCodes
{
    public const COUNT = 8;
    public function __construct(private readonly string $key)
    {
        if (strlen($key) !== 32) throw new RuntimeException('Invalid recovery key.');
    }
    private function digest(string $instance,int $uid,string $factor,string $code): string
    {
        if ($uid <= 0 || $instance === '' || $factor === '') throw new RuntimeException('Invalid recovery scope.');
        return hash_hmac('sha256',json_encode([$instance,$uid,$factor,$code], JSON_THROW_ON_ERROR),$this->key);
    }
    public function generate(string $instance,int $uid,string $factor): array
    {
        $codes = []; $hashes = [];
        while (count($codes) < self::COUNT) {
            $code = bin2hex(random_bytes(16));
            if (in_array($code,$codes,true)) continue;
            $codes[] = $code;
            $hashes[] = $this->digest($instance,$uid,$factor,$code);
        }
        return ['codes'=>$codes,'hashes'=>$hashes];
    }
    public static function validHashes(array $hashes): bool
    {
        if (!array_is_list($hashes) || count($hashes)>self::COUNT) return false;
        foreach ($hashes as $h) if (!is_string($h) || preg_match('/\A[0-9a-f]{64}\z/',$h)!==1) return false;
        return count(array_unique($hashes)) === count($hashes);
    }
    public function consume(string $instance,int $uid,string $factor,array $hashes,string $code): ?array
    {
        if (!self::validHashes($hashes)) throw new RuntimeException('Invalid recovery hashes.');
        if (preg_match('/\A[0-9a-f]{32}\z/',$code)!==1) return null;
        $digest = $this->digest($instance,$uid,$factor,$code);
        $match = false; $remaining = [];
        foreach ($hashes as $h) {
            if (hash_equals($h,$digest)) $match = true;
            else $remaining[] = $h;
        }
        return $match ? $remaining : null;
    }
}
