<?php
declare(strict_types=1);

use IliasMfa\AuditStore;

/** Called only inside the native system-admin gated plugin config controller.
 * No independent endpoint; all export data is generated in memory. */
final class ilMfa10AuditAdmin
{
    private const SESSION = 'ilias_mfa063_audit';
    private const TTL = 300;

    public static function issue(int $actor, string $client, string $session, int $now): array
    {
        return ['actor'=>$actor,'client'=>$client,'session'=>hash('sha256',$session),
            'issued'=>$now,'token'=>bin2hex(random_bytes(32))];
    }

    public static function valid(mixed $state, int $actor, string $client,string $session,int $now,mixed $token): bool
    {
        return $actor > 0 && $session !== '' && $client !== '' && is_array($state)
            && ($state['actor'] ?? null) === $actor && ($state['client'] ?? null) === $client
            && ($state['session'] ?? null) === hash('sha256',$session)
            && is_int($state['issued'] ?? null) && $state['issued'] <= $now && $state['issued'] > $now-self::TTL
            && is_string($token) && is_string($state['token'] ?? null) && hash_equals($state['token'],$token);
    }

    private static function esc(string $s): string
    {
        return htmlspecialchars($s,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');
    }

    private static function hidden(array $fields): string
    {
        $html = '';
        foreach ($fields as $key=>$value) $html .= '<input type="hidden" name="' . self::esc($key)
            . '" value="' . self::esc((string)$value) . '">';
        return $html;
    }

    private static function form(string $url, array $fields, string $button): string
    {
        return '<form method="post" action="' . self::esc($url) . '">' . self::hidden($fields)
            . '<button class="btn btn-default" name="cmd[configure]" value="1" type="submit">'
            . $button . '</button></form>';
    }

    public static function navigation(ilMultiFactorAuthPlugin $plugin,string $url): string
    {
        return self::form($url,['mfa_audit_action'=>'show'],self::esc($plugin->txt('audit_title')));
    }

    public static function render(ilMultiFactorAuthPlugin $plugin,AuditStore $store,array $body,
        int $operator,string $client,string $url,string $back): string
    {
        $t = static fn(string $k): string => self::esc($plugin->txt($k));
        $html = '<h3>' . $t('audit_title') . '</h3><p><a href="' . self::esc($back) . '">'
            . $t('audit_back') . '</a></p><p>' . $t('audit_notice') . '</p>';
        $now = time();
        $session = session_id();
        if ($session === '') return $html . '<p>' . $t('audit_unavailable') . '</p>';
        $op = $body['mfa_audit_action'] ?? null;
        $input = [];
        try {
            if ($session === '' || !in_array($op,['show','filter','next','export'],true))
                throw new RuntimeException('Invalid audit action.');
            if ($op !== 'show') {
                $state = ilSession::get(self::SESSION);
                ilSession::clear(self::SESSION);
                if (!self::valid($state,$operator,$client,$session,$now,$body['mfa_audit_token'] ?? null))
                    throw new RuntimeException('Invalid audit form.');
                foreach (['from','to','uid','event','before'] as $name)
                    if (array_key_exists('mfa_audit_'.$name,$body)) $input[$name]=$body['mfa_audit_'.$name];
                if ($op !== 'next') unset($input['before']);
            }
            $data = $store->query($input,$now,$op === 'export');
            if ($op === 'export') {
                if ($data['more']) {
                    $html .= '<div class="alert alert-warning">' . $t('audit_export_limit') . '</div>';
                    $data = $store->query($input,$now);
                } else {
                    $csv = AuditStore::csv($data['rows']);
                    // Refuse the export when the export event could not be recorded.
                    if (headers_sent() || !$store->record('audit_export',$operator,$operator,time()))
                        throw new RuntimeException('Audit export unavailable.');
                    header('Content-Type: text/csv; charset=UTF-8');
                    header('Content-Disposition: attachment; filename="ilias-mfa-audit.csv"');
                    header('X-Content-Type-Options: nosniff');
                    echo $csv;
                    exit;
                }
            }
        } catch (Throwable $e) {
            // Fixed messages only; no SQL, POST values or exception text.
            $html .= '<div role="status" class="alert alert-warning">' . $t('audit_unavailable') . '</div>';
            try { $data = $store->query([],$now); }
            catch (Throwable $ignored) { return $html; }
        }
        $f = $data['filters'];
        $state = self::issue($operator,$client,$session,time());
        ilSession::set(self::SESSION,$state);
        $fields = ['mfa_audit_token'=>$state['token']];
        $html .= '<form method="post" action="' . self::esc($url) . '">'
            . self::hidden($fields + ['mfa_audit_action'=>'filter'])
            . '<div class="form-group"><label for="mfa_audit_from">' . $t('audit_from') . '</label>'
            . '<input class="form-control" type="date" id="mfa_audit_from" name="mfa_audit_from" required value="' . self::esc($f['from']) . '"></div>'
            . '<div class="form-group"><label for="mfa_audit_to">' . $t('audit_to') . '</label>'
            . '<input class="form-control" type="date" id="mfa_audit_to" name="mfa_audit_to" required value="' . self::esc($f['to']) . '"></div>'
            . '<div class="form-group"><label for="mfa_audit_uid">' . $t('audit_user') . '</label>'
            . '<input class="form-control" inputmode="numeric" id="mfa_audit_uid" name="mfa_audit_uid" maxlength="10" value="'
            . ($f['uid'] === 0 ? '' : (string)$f['uid']) . '"></div>'
            . '<div class="form-group"><label for="mfa_audit_event">' . $t('audit_event') . '</label>'
            . '<select class="form-control" id="mfa_audit_event" name="mfa_audit_event"><option value="">' . $t('audit_all') . '</option>';
        foreach (AuditStore::EVENTS as $event) $html .= '<option value="' . $event . '"'
            . ($event === $f['event'] ? ' selected' : '') . '>' . $t('audit_event_'.$event) . '</option>';
        $html .= '</select></div><button name="cmd[configure]" value="1" type="submit" class="btn btn-primary">'
            . $t('audit_filter') . '</button></form>';
        $filters = $fields + ['mfa_audit_from'=>$f['from'],'mfa_audit_to'=>$f['to'],
            'mfa_audit_uid'=>$f['uid'] === 0 ? '' : $f['uid'],'mfa_audit_event'=>$f['event']];
        $html .= self::form($url,$filters + ['mfa_audit_action'=>'export'],$t('audit_export'));
        if (!$data['rows']) return $html . '<p>' . $t('audit_empty') . '</p>';
        $html .= '<div class="table-responsive"><table class="table table-striped"><thead><tr>';
        foreach (['audit_id','audit_date','audit_event','audit_user','audit_actor'] as $column)
            $html .= '<th scope="col">' . $t($column) . '</th>';
        $html .= '</tr></thead><tbody>';
        foreach ($data['rows'] as $r) {
            $html .= '<tr><th scope="row">' . $r['audit_id'] . '</th><td>'
                . gmdate('Y-m-d H:i:s',$r['occurred_at']) . '</td><td>' . $t('audit_event_'.$r['event'])
                . '</td><td>' . $r['usr_id'] . '</td><td>' . $r['actor_id'] . '</td></tr>';
        }
        $html .= '</tbody></table></div>';
        if ($data['more']) {
            $last = $data['rows'][count($data['rows'])-1];
            $html .= self::form($url,$filters + ['mfa_audit_action'=>'next','mfa_audit_before'=>$last['audit_id']],$t('audit_next'));
        }
        return $html;
    }
}
