<?php
declare(strict_types=1);

namespace IliasMfa;

use ilDBInterface;
use RuntimeException;
use Throwable;

/**
 * One-shot role operation, not a dynamic role policy. All writes and audit
 * rows commit together. Never reads or changes factor contents or quotas.
 */
final class RolePolicyStore
{
    public const MAX_MEMBERS = 100;
    private const P = EnrollmentStore::POLICY;
    private const F = EnrollmentStore::FACTOR;

    public function __construct(private readonly ilDBInterface $db,
        private readonly int $actor, private readonly int $rescue,
        private readonly int $systemRole, private readonly int $anonymous) {}

    private function rows(string $sql, array $types = [], array $values = []): array
    {
        $result = $types === [] ? $this->db->query($sql) : $this->db->queryF($sql,$types,$values);
        $rows = [];
        while (($row = $this->db->fetchAssoc($result)) !== null) {
            if (!is_array($row)) throw new RuntimeException('Invalid role query.');
            $rows[] = $row;
        }
        return $rows;
    }

    private function one(string $sql, array $types = [], array $values = []): array
    {
        $rows = $this->rows($sql,$types,$values);
        if (count($rows) !== 1) throw new RuntimeException('Invalid role lookup.');
        return $rows[0];
    }

    public function roles(string $search): array
    {
        if (strlen($search) > 255) throw new RuntimeException('Invalid search.');
        return $this->rows("SELECT obj_id,title FROM object_data WHERE type='role'"
            . ' AND (%s=0 OR obj_id<>%s) AND (%s=\'\' OR LOCATE(%s,title)>0) ORDER BY title,obj_id LIMIT 51',
            ['integer','integer','text','text'],[$this->rescue,$this->systemRole,$search,$search]);
    }

    /** Counts recorded account states, not proof of working authentication. */
    public function summary(): array
    {
        $r = $this->one('SELECT COUNT(*) AS recorded,'
            . ' COALESCE(SUM(p.mfa_required=1 AND f.usr_id IS NOT NULL AND p.setup_allowed=0),0) AS `protected`,'
            . ' COALESCE(SUM(p.mfa_required=1 AND f.usr_id IS NULL AND p.setup_allowed=1),0) AS pending,'
            . ' COALESCE(SUM(p.mfa_required=1 AND ((f.usr_id IS NULL AND p.setup_allowed=0)'
            . ' OR (f.usr_id IS NOT NULL AND p.setup_allowed=1))),0) AS inconsistent,'
            . ' COALESCE(SUM(COALESCE(p.mfa_required,0)=0 AND f.usr_id IS NOT NULL),0) AS `optional`'
            . ' FROM (SELECT usr_id FROM '.self::P.' UNION SELECT usr_id FROM '.self::F.') ids'
            . ' INNER JOIN usr_data u ON u.usr_id=ids.usr_id'
            . ' LEFT JOIN '.self::P.' p ON p.usr_id=ids.usr_id'
            . ' LEFT JOIN '.self::F.' f ON f.usr_id=ids.usr_id');
        return array_map(static fn($v): int => (int)$v,$r);
    }

    private function settings(string $lock): array
    {
        $rows = $this->rows("SELECT keyword,value FROM settings WHERE module='common'"
            . " AND keyword IN ('auth_mode','system_role_id','anonymous_user_id') ORDER BY keyword".$lock);
        $s = [];
        foreach ($rows as $row) {
            if (isset($s[$row['keyword']])) throw new RuntimeException('Duplicate setting.');
            $s[$row['keyword']] = (string)$row['value'];
        }
        if (($s['system_role_id'] ?? '') !== (string)$this->systemRole
            || ($s['anonymous_user_id'] ?? '') !== (string)$this->anonymous
            || !isset($s['auth_mode']) || $this->rescue < 0 || $this->actor <= 0
            || $this->actor === $this->anonymous || $this->systemRole <= 0) {
            throw new RuntimeException('Native settings changed.');
        }
        return $s;
    }

    public function preview(int $role, bool $authorize, bool $locking = false, string $operation = 'enable'): array
    {
        if (!in_array($operation, ['enable','disable'], true) || ($operation === 'disable' && $authorize)) {
            throw new RuntimeException('Invalid role operation.');
        }
        if ($role <= 0 || ($this->rescue > 0 && $role === $this->systemRole)) throw new RuntimeException('Invalid role.');
        $lock = $locking ? ' FOR UPDATE' : '';
        $settings = $this->settings($lock);
        $this->one('SELECT usr_id FROM rbac_ua WHERE rol_id=%s AND usr_id=%s'.$lock,
            ['integer','integer'],[$this->systemRole,$this->actor]);
        $title = $this->one("SELECT title FROM object_data WHERE type='role' AND obj_id=%s".$lock,
            ['integer'],[$role]);
        $rows = $this->rows('SELECT m.usr_id,u.login,u.active,u.auth_mode,'
            . ' a.usr_id AS admin_id,p.mfa_required,p.setup_allowed,p.revision,p.totp_only,'
            . ' f.usr_id AS factor_id,f.enrolled_at'
            . ' FROM rbac_ua m LEFT JOIN usr_data u ON u.usr_id=m.usr_id'
            . ' LEFT JOIN rbac_ua a ON a.usr_id=m.usr_id AND a.rol_id=%s'
            . ' LEFT JOIN '.self::P.' p ON p.usr_id=m.usr_id'
            . ' LEFT JOIN '.self::F.' f ON f.usr_id=m.usr_id'
            . ' WHERE m.rol_id=%s ORDER BY m.usr_id LIMIT 101'.$lock,
            ['integer','integer'],[$this->systemRole,$role]);
        if (count($rows) > self::MAX_MEMBERS) throw new RuntimeException('Role too large.');
        $members = [];
        foreach ($rows as $r) {
            $uid = (int)$r['usr_id'];
            if ($uid <= 0 || isset($members[$uid])) throw new RuntimeException('Invalid member.');
            $revision = $r['revision'];
            if ($revision !== null && (!is_string($revision) || !preg_match('/\A[0-9a-f]{64}\z/',$revision)
                || !in_array($r['mfa_required'],[0,1,'0','1'],true)
                || !in_array($r['setup_allowed'],[0,1,'0','1'],true)
                || !in_array($r['totp_only'],[0,1,'0','1'],true)
                || ((int)$r['totp_only']===1 && (int)$r['mfa_required']!==1))) {
                throw new RuntimeException('Invalid policy.');
            }
            $factor = $r['factor_id'] !== null;
            $required = (int)$r['mfa_required'] === 1;
            $setup = (int)$r['setup_allowed'] === 1;
            $action = match (true) {
                $uid === $this->anonymous,
                    $this->rescue > 0 && (in_array($uid,[$this->actor,$this->rescue],true) || $r['admin_id'] !== null) => 'excluded',
                $operation === 'disable' && $uid === $this->actor => 'excluded_self',
                $operation === 'disable' && (int)$r['totp_only']===1 => 'excluded',
                !is_string($r['login']) || $r['login'] === '', (int)$r['active'] !== 1 => 'inactive',
                $r['auth_mode'] !== 'local' && !($r['auth_mode'] === 'default' && $settings['auth_mode'] === '1') => 'external',
                $setup && (!$required || $factor), $required && !$factor && !$setup => 'inconsistent',
                $operation === 'disable' => $required ? ($setup ? 'disable_pending' : 'disable') : 'optional',
                $required => $setup ? 'pending' : 'protected',
                $factor => 'enable',
                $authorize => 'authorize',
                default => 'no_factor',
            };
            $members[$uid] = ['uid'=>$uid,'login'=>$r['login'],'active'=>(int)$r['active'],
                'mode'=>$r['auth_mode'],'admin'=>$r['admin_id']!==null,'factor'=>$factor,
                'enrolled_at'=>$r['enrolled_at']===null ? null : (string)$r['enrolled_at'],
                'required'=>$required,'setup'=>$setup,'revision'=>$revision,'totp_only'=>(int)$r['totp_only']===1,'action'=>$action];
        }
        return ['role'=>$role,'title'=>(string)$title['title'],'authorize'=>$authorize,'operation'=>$operation,
            'settings'=>$settings,'members'=>$members];
    }

    private function state(bool $active): void
    {
        $r = $this->one('SELECT @@session.autocommit AS ac, @@session.in_transaction AS tx,'
            . ' @@session.tx_isolation AS iso');
        if ((string)$r['ac']!=='1' || (string)$r['tx']!==($active?'1':'0')
            || !in_array($r['iso'],['REPEATABLE-READ','SERIALIZABLE'],true)) {
            throw new RuntimeException('Unqualified transaction state.');
        }
    }

    public function apply(array $plan, int $now): int
    {
        if ($now <= 0 || get_class($this->db) !== 'ilDBPdoMySQLInnoDB') {
            throw new RuntimeException('Unqualified adapter.');
        }
        if (!isset($plan['operation']) || !in_array($plan['operation'], ['enable','disable'], true)) {
            throw new RuntimeException('Invalid preview operation.');
        }
        $this->state(false); // Never commit or roll back a caller's transaction.
        $e = $this->one("SELECT COUNT(*) AS n FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()"
            . " AND TABLE_TYPE='BASE TABLE' AND ENGINE='InnoDB' AND TABLE_NAME IN"
            . " ('usr_data','object_data','rbac_ua','settings','".self::P."','".self::F."','".AuditStore::TABLE."')");
        if ((int)$e['n'] !== 7) throw new RuntimeException('InnoDB required.');
        $this->state(false);
        try {
            $this->db->manipulate('START TRANSACTION READ WRITE');
            $this->state(true);
            // Lock current native role, assignments, settings, users and MFA
            // rows (including gaps under REPEATABLE READ) before comparing.
            if ($this->preview($plan['role'],$plan['authorize'],true,$plan['operation']) !== $plan)
                throw new RuntimeException('Preview stale.');
            $count = 0;
            $audit = new AuditStore($this->db);
            foreach ($plan['members'] as $m) {
                if (!in_array($m['action'],['enable','authorize','disable','disable_pending'],true)) continue;
                $setup = (int)($m['action']==='authorize');
                $rev = bin2hex(random_bytes(32));
                $disabling = in_array($m['action'],['disable','disable_pending'],true);
                if ($disabling) {
                    // Same individual policy semantics as EnrollmentStore::change:
                    // cancel any pending enrollment and invalidate old proofs.
                    // Neither the factor nor the persistent attempt budget is touched.
                    $n = $this->db->manipulateF('UPDATE '.self::P
                        . ' SET mfa_required=0,revision=%s,changed_at=%s,changed_by=%s,setup_allowed=0'
                        . ' WHERE usr_id=%s AND revision=%s AND mfa_required=1',
                        ['text','integer','integer','integer','text'],
                        [$rev,$now,$this->actor,$m['uid'],$m['revision']]);
                } elseif ($m['revision'] === null) {
                    $n = $this->db->manipulateF('INSERT INTO '.self::P
                        . ' (usr_id,mfa_required,revision,changed_at,changed_by,setup_allowed) VALUES (%s,1,%s,%s,%s,%s)',
                        ['integer','text','integer','integer','integer'],[$m['uid'],$rev,$now,$this->actor,$setup]);
                } else {
                    $n = $this->db->manipulateF('UPDATE '.self::P
                        . ' SET mfa_required=1,revision=%s,changed_at=%s,changed_by=%s,setup_allowed=%s'
                        . ' WHERE usr_id=%s AND revision=%s AND mfa_required=0',
                        ['text','integer','integer','integer','integer','text'],
                        [$rev,$now,$this->actor,$setup,$m['uid'],$m['revision']]);
                }
                if ($n !== 1 || !$audit->record($disabling ? 'disable' : $m['action'],$m['uid'],$this->actor,$now))
                    throw new RuntimeException('Policy or audit write refused.');
                ++$count;
            }
            $this->state(true);
            $this->db->manipulate('COMMIT AND NO CHAIN NO RELEASE');
            $this->state(false);
            return $count;
        } catch (Throwable $e) {
            try {
                $this->db->manipulate('ROLLBACK AND NO CHAIN NO RELEASE');
                $this->state(false);
            } catch (Throwable $ignored) {
                error_log('[ILIAS MFA 0.9.0] role_rollback_unverified');
            }
            throw $e;
        }
    }
}
