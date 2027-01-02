<?php

declare(strict_types=1);

namespace IliasMfa;

/**
 * Storage contract for the development pilot. The adapter must keep each
 * client's records isolated and implement consume() as one atomic statement.
 */
interface FactorStore
{
    /** @return array{ciphertext: string, last_counter: int, enrolled_at: int}|null */
    public function find(int $userId): ?array;

    /** Insert only; never overwrite an already enrolled factor. */
    public function create(int $userId, string $ciphertext, int $counter, int $now): bool;

    /** Update only when both the encrypted record and old counter still match. */
    public function consume(int $userId, string $ciphertext, int $previous, int $next): bool;

    /** Used only by the non-enforcing development pilot. */
    public function remove(int $userId): void;
}
