<?php
declare(strict_types=1);
require __DIR__.'/../plugin/MultiFactorAuth/classes/class.ilMfa10RoleAdmin.php';
$actor=9; $client='fixture'; $epoch=str_repeat('a',64); $session='fixture-session'; $now=2000;
$token=bin2hex(random_bytes(32));
$s=['binding'=>[$actor,$client,$epoch,hash('sha256',$session)],'created'=>$now,'token'=>$token,'plan'=>[]];
$valid=static fn(...$overrides) => ilMfa10RoleAdmin::valid(...array_replace(
    ['state'=>$s,'actor'=>$actor,'client'=>$client,'epoch'=>$epoch,'session'=>$session,'now'=>$now,'token'=>$token],
    $overrides));
function checkForm090(bool $ok,string $label): void {
    if (!$ok) throw new RuntimeException($label);
    echo 'OK formulaire rôle : '.$label.PHP_EOL;
}
checkForm090($valid(),'formulaire valide');
checkForm090(!$valid(actor:10),'autre administrateur');
checkForm090(!$valid(client:'other'),'autre client');
checkForm090(!$valid(epoch:'other'),'autre génération de raccord');
checkForm090(!$valid(session:'other') && !$valid(session:''),'autre session ou session vide');
checkForm090(!$valid(now:2300) && $valid(now:2299),'frontière cinq minutes');
checkForm090(!$valid(now:1999),'recul de l’horloge');
checkForm090(!$valid(token:[]) && !$valid(token:'bad'),'CSRF invalide');
checkForm090(!$valid(state:[]),'formulaire consommé');

function rejectsForm113(mixed $operation,mixed $authorize): bool {
    try { ilMfa10RoleAdmin::operation($operation,$authorize); return false; }
    catch (RuntimeException $e) { return true; }
}
checkForm090(ilMfa10RoleAdmin::operation('disable',null)==='disable','retrait explicite');
checkForm090(ilMfa10RoleAdmin::operation('enable','yes')==='enable','activation avec autorisation');
checkForm090(rejectsForm113('disable','yes'),'retrait et autorisation mutuellement exclusifs');
checkForm090(rejectsForm113(null,null) && rejectsForm113(['disable'],null)
    && rejectsForm113('reset',null) && rejectsForm113('enable',['yes']),'opérations et types invalides refusés');
