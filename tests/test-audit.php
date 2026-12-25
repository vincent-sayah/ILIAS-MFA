<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') exit(2);
interface ilDBInterface {
    public function manipulateF(string $sql,array $types,array $values): int;
    public function queryF(string $sql,array $types,array $values);
    public function fetchAssoc($result): ?array;
}
final class AuditFixture implements ilDBInterface {
    public array $writes = [], $queries = [], $rows = [];
    public bool $down = false;
    public function manipulateF(string $sql,array $types,array $values): int {
        if ($this->down) throw new RuntimeException('fictitious internal error');
        $this->writes[]=[$sql,$types,$values]; return 1;
    }
    public function queryF(string $sql,array $types,array $values) {
        $this->queries[]=[$sql,$types,$values]; return new ArrayIterator($this->rows);
    }
    public function fetchAssoc($result): ?array {
        if (!$result->valid()) return null;
        $row=$result->current(); $result->next(); return $row;
    }
}
require __DIR__.'/../src/AuditStore.php';
require __DIR__.'/../plugin/MultiFactorAuth/classes/class.ilMfa10AuditAdmin.php';
use IliasMfa\AuditStore;

function checkAudit(bool $ok,string $label): void {
    if (!$ok) throw new RuntimeException($label);
    echo "OK audit : ".$label."\n";
}
function refused(callable $fn): bool {
    try { $fn(); } catch (Throwable $e) { return true; }
    return false;
}
$now=1798200000;
$db=new AuditFixture();
$audit=new AuditStore($db);
checkAudit($audit->record('login_failed',101,101,$now),'événement fixe écrit');
checkAudit($db->writes[0][1] === ['integer','text','integer','integer']
    && $db->writes[0][2] === [$now,'login_failed',101,101],'uniquement quatre paramètres typés');
checkAudit(!$audit->record('secret=fixture',101,101,$now)
    && !$audit->record('login_started',0,101,$now)
    && !$audit->record('login_started',101,0,$now)
    && count($db->writes)===1,'événement libre et identifiants invalides refusés');
$db->down=true;
checkAudit(!$audit->record('login_started',101,101,$now),'panne d’écriture sans exception');
$db->down=false;
foreach ([
    ['from'=>'2026-02-30'],['from'=>'2026-12-26','to'=>'2026-12-25'],
    ['from'=>'2026-01-01','to'=>'2026-12-25'],['uid'=>'1 OR 1=1'],
    ['uid'=>['101']],['event'=>'xyz'],['before'=>'1;DROP'],['to'=>[]],
] as $input) checkAudit(refused(fn()=> AuditStore::filters($input,$now)),'filtre invalide refusé');
$input=['from'=>'2026-12-25','to'=>'2026-12-25','uid'=>'101','event'=>'login_failed','before'=>'123'];
$f=AuditStore::filters($input,$now);
checkAudit($f['end']-$f['start']===86400 && $f['uid']===101,'journée UTC incluse');
$row=['audit_id'=>'122','occurred_at'=>(string)$now,'event'=>'login_failed','usr_id'=>'101','actor_id'=>'101'];
$db->rows=[$row];
$data=$audit->query($input,$now);
checkAudit($data['rows'][0]['audit_id']===122 && !$data['more'],'lecture normalisée');
$q=end($db->queries);
checkAudit(str_contains($q[0],'AND usr_id=%s AND `event`=%s AND audit_id<%s')
    && $q[2]===[$f['start'],$f['end'],101,'login_failed',123],'requête filtrée paramétrée');
$audit->query($input,$now,true);
$q=end($db->queries);
checkAudit(!str_contains($q[0],'audit_id<') && str_ends_with($q[0],'LIMIT 5001'),'export ignore curseur et reste borné');
$db->rows=array_fill(0,101,$row);
$data=$audit->query([],$now);
checkAudit(count($data['rows'])===100 && $data['more'],'pagination 100 lignes + témoin');
$db->rows=array_fill(0,5001,$row);
$data=$audit->query([],$now,true);
checkAudit(count($data['rows'])===5000 && $data['more'],'dépassement export identifié');
$csv=AuditStore::csv([$row]);
checkAudit(str_contains($csv,'event_id,date_utc,event,user_id,actor_id')
    && str_contains($csv,',login_failed,101,101'),'CSV en-tête et données');
checkAudit(refused(fn()=> AuditStore::csv([array_replace($row,['event'=>'=FORMULA'])]))
    && refused(fn()=> AuditStore::csv([array_replace($row,['usr_id'=>'=FORMULA'])])),'formules et données hors vocabulaire refusées');
$state=ilMfa10AuditAdmin::issue(6,'fixture','session',$now);
$token=$state['token'];
checkAudit(ilMfa10AuditAdmin::valid($state,6,'fixture','session',$now,$token),'jeton export valide');
checkAudit(!ilMfa10AuditAdmin::valid($state,7,'fixture','session',$now,$token)
    && !ilMfa10AuditAdmin::valid($state,6,'other','session',$now,$token)
    && !ilMfa10AuditAdmin::valid($state,6,'fixture','other',$now,$token)
    && !ilMfa10AuditAdmin::valid($state,6,'fixture','session',$now+300,$token)
    && !ilMfa10AuditAdmin::valid($state,6,'fixture','session',$now,[$token])
    && !ilMfa10AuditAdmin::valid(null,6,'fixture','session',$now,$token),'export lié à acteur/client/session et expiration');
echo "Contrôles du journal terminés : aucun compte ILIAS touché.\n";
