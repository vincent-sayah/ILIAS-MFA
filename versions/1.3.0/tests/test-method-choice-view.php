<?php
declare(strict_types=1);

require __DIR__.'/../MultiFactorAuth/src/MethodChoiceView.php';

use IliasMfa\MethodChoiceView;

function check(bool $ok, string $label): void
{
    if (!$ok) throw new RuntimeException('FAIL: '.$label);
    echo 'OK: '.$label.PHP_EOL;
}

$action = 'ilias.php?cmd=doStandardAuthentication&client_id=lab';
$csrf = str_repeat('a',64);
$fr = MethodChoiceView::render(true,true,$action,$csrf);
$en = MethodChoiceView::render(false,true,$action,$csrf);
$restricted = MethodChoiceView::render(true,false,$action,$csrf);
$restrictedEn = MethodChoiceView::render(false,false,$action,$csrf);

foreach ([$fr,$en,$restricted,$restrictedEn] as $html) {
    check(substr_count($html,'<form method="post"')===1 && substr_count($html,'</form>')===1,
        'single POST form');
    check(substr_count($html,'name="mfa10_csrf" value="'.$csrf.'"')===1,
        'native CSRF token preserved once');
    check(str_contains($html,'action="ilias.php?cmd=doStandardAuthentication&amp;client_id=lab"'),
        'native action correctly escaped');
    check(substr_count($html,'name="mfa10_step" value="choose_totp"')===1
        && substr_count($html,'name="mfa10_step" value="cancel"')===1,
        'native TOTP and cancel actions preserved');
    check(!preg_match('/<(script|iframe|img|link|iframe)\b/i',$html)
        && !str_contains($html,'https://')&&!str_contains($html,'http://'),
        'no external resources or scripts');
    check(str_contains($html,'aria-labelledby="mfa-method-choice-title"')
        && str_contains($html,'id="mfa-method-choice-title"'),
        'choice has accessible heading');
}
foreach ([$fr,$en] as $html) {
    check(substr_count($html,'name="mfa10_step" value="choose_email"')===1,
        'email action if permitted');
}
foreach ([$restricted,$restrictedEn] as $html) {
    check(!str_contains($html,'value="choose_email"')
        && !str_contains($html,'id="mfa-choice-email-title"'),
        'no email action or card if unavailable or TOTP enforced');
}
check(str_contains($fr,'Google Authenticator')&&str_contains($fr,'Microsoft Authenticator')
    &&str_contains($fr,'2FAS Authenticator')&&str_contains($fr,'Aegis Authenticator'),
    'mobile app examples');
check(str_contains($fr,'30 secondes')&&str_contains($fr,'cinq minutes')
    &&str_contains($fr,'QR code')&&str_contains($fr,'messagerie'),
    'French practical explanations');
check(str_contains($en,'30 seconds')&&str_contains($en,'five minutes')
    &&str_contains($en,'QR code')&&str_contains($en,'mailbox'),
    'English practical explanations');
$encoded=MethodChoiceView::render(true,true,'ilias.php?x="quoted"&y=2','" onfocus="bad');
check(!str_contains($encoded,'action="ilias.php?x="')
    && !str_contains($encoded,'value="" onfocus=')&&str_contains($encoded,'&quot;'),
    'attributes cannot inject markup');
echo "Enrollment choice view tests completed (rendering only).\n";
