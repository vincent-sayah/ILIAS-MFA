<?php
declare(strict_types=1);

use IliasMfa\RolePolicyStore;

/** Restricted to ConfigGUI's native administrator guard. No independent URL. */
final class ilMfa10RoleAdmin
{
    private const KEY = 'ilias_mfa090_role_admin';

    public static function valid(mixed $state, int $actor, string $client, string $epoch,
        string $session, int $now, mixed $token): bool
    {
        return $actor>0 && $client!=='' && $epoch!=='' && $session!=='' && is_array($state)
            && ($state['binding']??null)===[$actor,$client,$epoch,hash('sha256',$session)]
            && is_int($state['created']??null) && $state['created']<=$now && $now-$state['created']<300
            && is_string($state['token']??null) && is_string($token) && hash_equals($state['token'],$token);
    }

    public static function render(ilMultiFactorAuthPlugin $plugin, RolePolicyStore $store,
        array $body, int $actor, string $client, string $epoch, bool $active, string $url): string
    {
        $esc = static fn(string $s): string => htmlspecialchars($s,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');
        $t = static fn(string $k): string => $esc($plugin->txt($k));
        if (session_id()==='') throw new RuntimeException('Session unavailable.');
        $now = time();
        $binding = [$actor,$client,$epoch,hash('sha256',session_id())];
        $s = ilSession::get(self::KEY);
        $valid = self::valid($s,$actor,$client,$epoch,session_id(),$now,$body['mfa_role_csrf']??null);
        $action = $body['mfa_role_action']??'view';
        $plan = null;
        $search = '';
        $message = '';
        // Consume before executing; refresh, replay and expired previews fail.
        ilSession::set(self::KEY,[]);
        try {
            if ($action === 'confirm') {
                if (!$active || !$valid || !is_array($s['plan']??null)
                    || ($body['mfa_role_confirm']??null)!=='yes') throw new RuntimeException('Invalid confirmation.');
                $n = $store->apply($s['plan'],$now);
                $message = '<p role="status" class="alert alert-success">'.$t('role_applied').' : '.$n.'</p>';
            } elseif ($action === 'preview') {
                $id = $body['mfa_role_id']??null;
                if (!$active || !$valid || !is_string($id) || !preg_match('/\A[1-9][0-9]{0,9}\z/',$id)
                    || (int)$id>2147483647) throw new RuntimeException('Invalid selection.');
                $plan = $store->preview((int)$id,($body['mfa_role_authorize']??null)==='yes');
            } elseif ($action === 'search') {
                if (!$valid || !is_string($body['mfa_role_search']??null)
                    || strlen($body['mfa_role_search'])>255) throw new RuntimeException('Invalid search.');
                $search = $body['mfa_role_search'];
            } elseif ($action !== 'view') throw new RuntimeException('Invalid action.');
        } catch (Throwable $e) {
            $message = '<p role="status" class="alert alert-warning">'.$t('role_refused').'</p>';
            error_log('[ILIAS MFA 0.9.0] role_operation_refused');
        }
        $token = bin2hex(random_bytes(32));
        $form = '<form method="post" action="'.$esc($url).'"><input type="hidden" name="mfa_role_csrf" value="'.$token.'">';
        $button = static fn(string $a,string $label): string => '<input type="hidden" name="mfa_role_action" value="'.$a.'"><button class="btn btn-primary" type="submit" name="cmd[configure]" value="1">'.$label.'</button>';
        $html = '<h3>'.$t('role_dashboard').'</h3>'.$message.'<dl>';
        foreach ($store->summary() as $key=>$value) $html .= '<dt>'.$t('role_count_'.$key).'</dt><dd>'.$value.'</dd>';
        $html .= '</dl><p>'.$t('role_clock').' : '.$esc(gmdate('Y-m-d H:i:s',$now)).' UTC. '.$t('role_clock_note').'</p>'
            . '<h3>'.$t('role_title').'</h3><p>'.$t('role_scope').'</p>';
        if (!$active) return $html.'<p>'.$t('role_inactive').'</p>';
        if ($plan !== null) {
            $html .= '<h4>'.$esc($plan['title']).' (ID '.$plan['role'].')</h4><div class="table-responsive">'
                . '<table class="table table-striped"><thead><tr><th scope="col">'.$t('policy_login_label').'</th>'
                . '<th scope="col">'.$t('role_action').'</th></tr></thead><tbody>';
            $count = 0;
            foreach ($plan['members'] as $m) {
                $html .= '<tr><th scope="row">'.$esc((string)$m['login']).' (ID '.$m['uid'].')</th><td>'.$t('role_member_'.$m['action']).'</td></tr>';
                if (in_array($m['action'],['enable','authorize'],true)) ++$count;
            }
            $html .= '</tbody></table></div><p>'.$t('role_changes').' : '.$count.'</p>';
            if ($count>0) $html .= $form.'<p><label><input type="checkbox" required name="mfa_role_confirm" value="yes"> '
                .$t('role_confirm').'</label></p>'.$button('confirm',$t('role_apply')).'</form>';
        }
        $html .= $form.'<label for="mfa_role_search">'.$t('role_search').'</label>'
            . '<input class="form-control" id="mfa_role_search" name="mfa_role_search" maxlength="255" value="'.$esc($search).'">'
            . $button('search',$t('role_search_button')).'</form>';
        $roles = $store->roles($search);
        if (count($roles)>50) $html .= '<p>'.$t('role_search_limit').'</p>';
        $html .= $form.'<label for="mfa_role_id">'.$t('role_select').'</label><select class="form-control" id="mfa_role_id" name="mfa_role_id" required><option value=""></option>';
        foreach (array_slice($roles,0,50) as $r) $html .= '<option value="'.(int)$r['obj_id'].'">'.$esc((string)$r['title']).' (ID '.(int)$r['obj_id'].')</option>';
        $html .= '</select><p><label><input type="checkbox" name="mfa_role_authorize" value="yes"> '.$t('role_include_new').'</label></p>'
            .$button('preview',$t('role_preview')).'</form>';
        ilSession::set(self::KEY,['binding'=>$binding,'created'=>$now,'token'=>$token,'plan'=>$plan]);
        return $html;
    }
}
