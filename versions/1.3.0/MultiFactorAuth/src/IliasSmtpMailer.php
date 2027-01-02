<?php
declare(strict_types=1);

namespace IliasMfa;

use PHPMailer\PHPMailer\PHPMailer;
use Throwable;

/** Reuse the configured ILIAS SMTP settings, but not ilMimeMail::Send(),
 * which logs plaintext mail bodies and raises an event with the mail object.
 * No internal ILIAS inbox, no mail debug and no user-controlled headers.
 */
final class IliasSmtpMailer
{
    public function __construct(private readonly \ilSetting $settings) {}

    /** Require an explicit encrypted SMTP transport; no fallback to mail(). */
    public function available(): bool
    {
        try {
        $s=$this->settings;
        $host=$s->get('mail_smtp_host','');
        $port=$s->get('mail_smtp_port','');
        $encryption=$s->get('mail_smtp_encryption','');
        return class_exists(PHPMailer::class) && $s->get('mail_allow_external','0')==='1'
            && $s->get('mail_smtp_status','0')==='1'
            && is_string($host) && preg_match('/\A[A-Za-z0-9.-]{1,253}\z/',$host)===1
            && preg_match('/\A[0-9]{1,5}\z/',(string)$port)===1 && (int)$port>=1 && (int)$port<=65535
            && in_array($encryption,['tls','ssl'],true)
            && EmailOtp::validAddress($s->get('mail_system_sys_from_addr',''));
        } catch (Throwable $e) { return false; }
    }

    public function send(string $email,string $code): bool
    {
        if (!$this->available() || !EmailOtp::validAddress($email) || preg_match('/\A[0-9]{6}\z/',$code)!==1) return false;
        $mail=null;
        try {
            $s=$this->settings;
            $mail=new PHPMailer(true);
            $mail->isSMTP();
            $mail->Host=$s->get('mail_smtp_host','');
            $mail->Port=(int)$s->get('mail_smtp_port','');
            $mail->SMTPSecure=$s->get('mail_smtp_encryption','');
            $mail->SMTPAutoTLS=true;
            $mail->SMTPOptions=['ssl'=>['verify_peer'=>true,'verify_peer_name'=>true,'allow_self_signed'=>false]];
            $mail->SMTPDebug=0;
            $mail->Debugoutput=static function (): void {};
            $mail->SMTPKeepAlive=false;
            $mail->Timeout=10;
            $mail->Username=(string)$s->get('mail_smtp_user','');
            $mail->SMTPAuth=$mail->Username!=='';
            if ($mail->SMTPAuth) $mail->Password=(string)$s->get('mail_smtp_password','');
            $mail->CharSet='UTF-8';
            $mail->setFrom($s->get('mail_system_sys_from_addr',''),'ILIAS',false);
            $mail->addAddress($email);
            $mail->isHTML(false);
            $mail->Subject='ILIAS - Code de sécurité / Security code';
            $mail->Body="Votre code de sécurité ILIAS / Your ILIAS security code :\n\n".$code
                ."\n\nValable au maximum 5 minutes. Ne le partagez pas.\nValid for at most 5 minutes. Do not share it.\n";
            return $mail->send()===true;
        } catch (Throwable $e) {
            // Never disclose native SMTP errors, recipients, credentials or body.
            return false;
        } finally {
            if ($mail instanceof PHPMailer) {
                $mail->Body=''; $mail->Password='';
                try { $mail->smtpClose(); } catch (Throwable $ignored) {}
            }
        }
    }
}
