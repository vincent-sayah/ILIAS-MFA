<?php
declare(strict_types=1);
// No ILIAS installation, database, session or network required.
// php tests/test-public-112.php /opt/ILIAS10-MFA/MultiFactorAuth
if (PHP_SAPI !== 'cli' || $argc !== 2) exit(2);
require $argv[1].'/classes/class.ilMfa10AdminGUI.php';
function verify112(bool $value,string $label): void {
    if (!$value) throw new RuntimeException($label);
    echo "OK 1.1.2 : $label\n";
}
$cases=[
    [null,'GET',null,'dashboard'],
    ['diagnostic','GET',null,'diagnostic'],
    ['dashboard','GET',null,'dashboard'],
    ['users','GET',null,'users'],
    ['roles','GET',null,'roles'],
    ['audit','GET',null,'audit'],
    [['users'],'GET',null,null],
    ['unexpected','GET',null,null],
    ['users','POST',['mfa_action'=>'select'],'users'],
    ['roles','POST',['mfa_role_action'=>'preview'],'roles'],
    ['audit','POST',['mfa_audit_action'=>'export'],'audit'],
    ['roles','POST',['mfa_action'=>'policy_enable'],null],
    ['users','POST',['mfa_role_action'=>'confirm'],null],
    ['audit','POST',['mfa_role_action'=>'confirm'],null],
    ['users','POST',['mfa_action'=>'reset','mfa_audit_action'=>'show'],null],
    ['dashboard','POST',['mfa_action'=>'reset'],null],
    ['diagnostic','POST',['mfa_role_action'=>'confirm'],null],
    ['audit','POST',['mfa_audit_action'=>['export']],null],
    ['users','POST',null,null],
    [null,'POST',['mfa_action'=>'select'],null],
    ['roles','DELETE',null,null],
];
foreach ($cases as $i=>[$section,$method,$body,$expected]) {
    verify112(ilMfa10AdminGUI::requestSection($section,$method,$body)===$expected,"routage ".($i+1));
}
// Minimal native control/tabs doubles demonstrate link generation and active
// subtab. Actual ILIAS rendering and per-form CSRF are qualified on the VM.
final class ilMultiFactorAuthPlugin { public function txt(string $s): string {return $s;} }
final class Ctrl112 {
    public array $params=[];
    public function setParameter(object $obj,string $name,mixed $value): void {$this->params[$name]=$value;}
    public function getLinkTarget(object $obj,string $command): string {return 'ilias.php?cmd='.$command.'&'.http_build_query($this->params);}
}
final class Tabs112 {
    public array $links=[];
    public string $active='';
    public function addSubTab(string $id,string $label,string $url): void {$this->links[$id]=$url;}
    public function activateSubTab(string $id): void {$this->active=$id;}
}
final class Dic112 {
    private Ctrl112 $ctrl;
    private Tabs112 $tabs;
    public function __construct(){ $this->ctrl=new Ctrl112();$this->tabs=new Tabs112(); }
    public function ctrl(): Ctrl112{return $this->ctrl;}
    public function tabs(): Tabs112{return $this->tabs;}
}
foreach (['configure','mfaSettings'] as $command) {
    $DIC=new Dic112();
    $gui=new ilMfa10AdminGUI(new ilMultiFactorAuthPlugin(),new stdClass(),$command);
    $class=new ReflectionClass($gui);
    $class->getProperty('section')->setValue($gui,'audit');
    $class->getMethod('subTabs')->invoke($gui);
    $tabs=$DIC->tabs();
    verify112(count($tabs->links)===5 && $tabs->active==='mfa_audit',"$command cinq sous-onglets, sélection active");
    foreach ($tabs->links as $id=>$url) verify112(str_contains($url,'cmd='.$command.'&mfa_section='.substr($id,4)),"$command lien $id");
    verify112($DIC->ctrl()->params['mfa_section']==='audit',"$command action conserve le sous-onglet");
}
echo "Routage isolé qualifié ; aucun compte ILIAS modifié.\n";
