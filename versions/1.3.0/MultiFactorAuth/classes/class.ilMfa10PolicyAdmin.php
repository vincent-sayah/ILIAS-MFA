<?php

declare(strict_types=1);

use IliasMfa\SqlUserPolicyStore;

/** The policy listing never selects encrypted factor contents or passwords. */
final class ilMfa10PolicyAdmin
{
    public function __construct(private readonly ilDBInterface $db)
    {
    }

    public function store(): SqlUserPolicyStore
    {
        return new SqlUserPolicyStore(
            function (string $sql, array $types, array $values): ?array {
                $row = $this->db->fetchAssoc($this->db->queryF($sql, $types, $values));
                if ($row === null) {
                    return null;
                }
                if (!is_array($row)) {
                    throw new RuntimeException('Policy query unavailable.');
                }
                return $row;
            },
            fn(string $sql, array $types, array $values): int =>
                $this->db->manipulateF($sql, $types, $values)
        );
    }

    /** Only accounts having a recorded factor or policy; at most 50 rows. */
    public function listedAccounts(): array
    {
        $result = $this->db->query(
            'SELECT u.usr_id, u.login, CASE WHEN f.usr_id IS NULL THEN 0 ELSE 1 END AS enrolled,'
            . ' COALESCE(p.mfa_required, 0) AS mfa_required'
            . ' FROM (SELECT usr_id FROM ' . SqlUserPolicyStore::FACTORS
            . ' UNION SELECT usr_id FROM ' . SqlUserPolicyStore::TABLE . ') ids'
            . ' INNER JOIN usr_data u ON u.usr_id = ids.usr_id'
            . ' LEFT JOIN ' . SqlUserPolicyStore::FACTORS . ' f ON f.usr_id = u.usr_id'
            . ' LEFT JOIN ' . SqlUserPolicyStore::TABLE . ' p ON p.usr_id = u.usr_id'
            . ' ORDER BY u.login, u.usr_id LIMIT 50'
        );
        $rows = [];
        while (($row = $this->db->fetchAssoc($result)) !== null) {
            if (!is_array($row) || !in_array($row['enrolled'] ?? null, [0, 1, '0', '1'], true)
                || !in_array($row['mfa_required'] ?? null, [0, 1, '0', '1'], true)) {
                throw new RuntimeException('Policy listing unavailable.');
            }
            $rows[] = $row;
        }
        return $rows;
    }
}
