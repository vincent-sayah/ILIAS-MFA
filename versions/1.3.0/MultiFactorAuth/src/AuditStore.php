<?php
declare(strict_types=1);

namespace IliasMfa;

use DateTimeImmutable;
use DateTimeZone;
use ilDBInterface;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/** Per-client DB, fixed event vocabulary. No request strings or credentials. */
final class AuditStore
{
    public const TABLE = 'auth_authhk_mfa10_audit';
    public const PAGE = 100;
    public const EXPORT = 5000;
    public const EVENTS = [
        'login_started','login_verified','login_failed','login_blocked','login_cancelled','session_issued',
        'enrollment_failed','enrolled','recovery_used','personal_authorize','personal_recovery_renewed','personal_blocked',
        'authorize','enable','disable','reset','audit_export','offline_recovery','email_sent','email_send_failed','totp_forced','email_allowed','factor_method_changed',
    ];
    public function __construct(private readonly ilDBInterface $db) {}

    /** Best effort after the authoritative operation. No change to its result.
     * A failure is visible in the existing server log, without SQL or data. */
    public function record(string $event, int $uid, int $actor, int $now): bool
    {
        if (!in_array($event,self::EVENTS,true) || $uid < 1 || $uid > 2147483647
            || $actor < 1 || $actor > 2147483647 || $now < 1) return false;
        try {
            if ($this->db->manipulateF('INSERT INTO ' . self::TABLE
                . ' (occurred_at,`event`,usr_id,actor_id) VALUES (%s,%s,%s,%s)',
                ['integer','text','integer','integer'],[$now,$event,$uid,$actor]) === 1) return true;
        } catch (Throwable $e) {}
        try { error_log('[ILIAS MFA 0.6.3] audit_write_failed'); } catch (Throwable $ignored) {}
        return false;
    }

    private static function number(mixed $v, int $max = PHP_INT_MAX): int
    {
        if (is_int($v)) $n = $v;
        elseif (is_string($v) && preg_match('/\A(?:0|[1-9][0-9]{0,18})\z/', $v) === 1
            && (string)(int)$v === $v) $n = (int)$v;
        else throw new InvalidArgumentException('Invalid audit number.');
        if ($n < 0 || $n > $max) throw new InvalidArgumentException('Invalid audit number.');
        return $n;
    }

    private static function date(mixed $s): DateTimeImmutable
    {
        if (!is_string($s) || preg_match('/\A[0-9]{4}-[0-9]{2}-[0-9]{2}\z/', $s) !== 1)
            throw new InvalidArgumentException('Invalid audit date.');
        $d = DateTimeImmutable::createFromFormat('!Y-m-d',$s,new DateTimeZone('UTC'));
        if (!$d || $d->format('Y-m-d') !== $s || $d->getTimestamp() < 0)
            throw new InvalidArgumentException('Invalid audit date.');
        return $d;
    }

    /** Dates are inclusive UTC calendar days, at most 90 days per query. */
    public static function filters(array $input, int $now): array
    {
        $from = self::date($input['from'] ?? gmdate('Y-m-d',$now-6*86400));
        $to = self::date($input['to'] ?? gmdate('Y-m-d',$now));
        $end = $to->modify('+1 day')->getTimestamp();
        $start = $from->getTimestamp();
        if ($end <= $start || $end-$start > 90*86400) throw new InvalidArgumentException('Invalid audit range.');
        $uid = $input['uid'] ?? '';
        $target = $uid === '' ? 0 : self::number($uid,2147483647);
        $event = $input['event'] ?? '';
        if (!is_string($event) || ($event !== '' && !in_array($event,self::EVENTS,true)))
            throw new InvalidArgumentException('Invalid audit event.');
        $cursor = self::number($input['before'] ?? 0);
        return ['from'=>$from->format('Y-m-d'),'to'=>$to->format('Y-m-d'),
            'start'=>$start,'end'=>$end,'uid'=>$target,'event'=>$event,'before'=>$cursor];
    }

    /** SQL identifiers and limit are internal; filters always revalidated.
     * ID cursor avoids offset drift when new events arrive. */
    public function query(array $input, int $now, bool $export = false): array
    {
        $f = self::filters($input,$now);
        $sql = 'SELECT audit_id, occurred_at, `event`, usr_id, actor_id FROM ' . self::TABLE
            . ' WHERE occurred_at >= %s AND occurred_at < %s';
        $types = ['integer','integer'];
        $values = [$f['start'],$f['end']];
        if ($f['uid'] > 0) { $sql .= ' AND usr_id=%s'; $types[]='integer'; $values[]=$f['uid']; }
        if ($f['event'] !== '') { $sql .= ' AND `event`=%s'; $types[]='text'; $values[]=$f['event']; }
        if (!$export && $f['before'] > 0) { $sql .= ' AND audit_id<%s'; $types[]='integer'; $values[]=$f['before']; }
        $limit = ($export ? self::EXPORT : self::PAGE) + 1;
        $result = $this->db->queryF($sql . ' ORDER BY audit_id DESC LIMIT ' . $limit,$types,$values);
        $rows = [];
        while (($row = $this->db->fetchAssoc($result)) !== null) {
            if (!is_array($row) || count($rows) >= $limit) throw new RuntimeException('Invalid audit result.');
            $rows[] = self::normalize($row);
        }
        $more = count($rows) === $limit;
        if ($more) array_pop($rows);
        return ['filters'=>$f,'rows'=>$rows,'more'=>$more];
    }

    public static function normalize(array $row): array
    {
        $event = $row['event'] ?? null;
        if (!is_string($event) || !in_array($event,self::EVENTS,true)) throw new RuntimeException('Invalid audit event.');
        $id = self::number($row['audit_id'] ?? null);
        $at = self::number($row['occurred_at'] ?? null);
        $uid = self::number($row['usr_id'] ?? null,2147483647);
        $actor = self::number($row['actor_id'] ?? null,2147483647);
        if (min($id,$at,$uid,$actor) < 1) throw new RuntimeException('Invalid audit record.');
        return ['audit_id'=>$id,'occurred_at'=>$at,'event'=>$event,'usr_id'=>$uid,'actor_id'=>$actor];
    }

    /** Export only fixed vocabulary, UTC timestamp and validated positive IDs.
     * No user text, hence no spreadsheet formulas. Build before HTTP headers. */
    public static function csv(array $rows): string
    {
        if (count($rows) > self::EXPORT) throw new InvalidArgumentException('Audit export too large.');
        $h = fopen('php://temp','w+');
        if (!$h) throw new RuntimeException('CSV unavailable.');
        try {
            fputcsv($h,['event_id','date_utc','event','user_id','actor_id'],',','"','');
            foreach ($rows as $item) {
                $r = self::normalize($item);
                if (fputcsv($h,[$r['audit_id'],gmdate('Y-m-d H:i:s',$r['occurred_at']),$r['event'],
                    $r['usr_id'],$r['actor_id']],',','"','') === false) throw new RuntimeException('CSV unavailable.');
            }
            rewind($h);
            $csv = stream_get_contents($h);
            if (!is_string($csv)) throw new RuntimeException('CSV unavailable.');
            return $csv;
        } finally { fclose($h); }
    }
}
