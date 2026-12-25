<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/PersonalAction.php';
use IliasMfa\PersonalAction;

function checkPersonal(bool $ok, string $label): void {
    if (!$ok) throw new RuntimeException($label);
    echo "OK personnel : " . $label . "\n";
}
$c = 'fixture'; $u = 101; $session = 'fixture-session'; $epoch = str_repeat('a',64);
$revision = str_repeat('b',64); $now=1000;
$state = PersonalAction::issue($c,$u,$session,$epoch,$revision,$now);
$token = $state['token'];
checkPersonal(!in_array($session,$state,true),'session non stockée en clair');
checkPersonal(PersonalAction::consume($state,$c,$u,$session,$epoch,$revision,$now,$token,$revision),'formulaire valide');
foreach ([
    ['autre client','other',$u,$session,$epoch,$revision,$now,$token,$revision],
    ['autre compte',$c,102,$session,$epoch,$revision,$now,$token,$revision],
    ['autre session',$c,$u,'other',$epoch,$revision,$now,$token,$revision],
    ['autre recette',$c,$u,$session,str_repeat('c',64),$revision,$now,$token,$revision],
    ['politique modifiée',$c,$u,$session,$epoch,str_repeat('d',64),$now,$token,$revision],
    ['expiration',$c,$u,$session,$epoch,$revision,$now+300,$token,$revision],
    ['horloge en arrière',$c,$u,$session,$epoch,$revision,$now-1,$token,$revision],
    ['CSRF incorrect',$c,$u,$session,$epoch,$revision,$now,str_repeat('0',64),$revision],
    ['CSRF tableau',$c,$u,$session,$epoch,$revision,$now,[$token],$revision],
    ['révision falsifiée',$c,$u,$session,$epoch,$revision,$now,$token,''],
] as $case) {
    $label = array_shift($case);
    checkPersonal(!PersonalAction::consume($state,...$case),$label.' refusé');
}
checkPersonal(!PersonalAction::consume(null,$c,$u,$session,$epoch,$revision,$now,$token,$revision),'formulaire consommé refusé');
$optin = PersonalAction::issue($c,$u,$session,$epoch,'',$now);
checkPersonal(PersonalAction::consume($optin,$c,$u,$session,$epoch,'',$now,$optin['token'],''),'opt-in sans politique');
echo "Contrôles du formulaire personnel terminés.\n";
