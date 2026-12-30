<?php
declare(strict_types=1);

/** Read-only, advisory permission assessment. Never invokes a shell, reads
 * key bytes or traverses private backup contents from the web request. */
final class ilMfa10SecurityDiagnostic
{
    private static function esc(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    /** @return array{checked:int,issues:array,commands:array,manual:bool} */
    public static function inspect(string $root, string $plugin, array $references): array
    {
        $paths = [];
        $issues = [];
        $manual = false;
        $checked = 0;
        $limit = 6000;
        $addParents = static function (string $path, bool $dir) use (&$paths,$root): void {
            $paths[$path] = $dir;
            while ($path !== $root && str_starts_with($path,$root.'/')) {
                $path = dirname($path);
                $paths[$path] = true;
            }
        };
        $addParents($root,true);
        $addParents($root.'/ilias_version.php',false);
        $addParents($root.'/composer.json',false);
        $addParents($root.'/vendor/composer/vendor/autoload.php',false);
        foreach ($references as $path) {
            if (is_string($path) && preg_match('~\\Acomponents/ILIAS/[A-Za-z0-9._/-]+\\.php\\z~',$path)===1
                && !in_array('..',explode('/',$path),true)) $addParents($root.'/'.$path,false);
        }
        foreach ([$root.'/.mfa',$root.'/.mfa/transaction',$root.'/.mfa/archives',$root.'/.mfa/maintenance.lock'] as $path) {
            if (file_exists($path) || is_link($path)) $addParents($path,!str_ends_with($path,'.lock'));
        }
        // Check the web-visible code trees, not ILIAS data/uploads or cache.
        // Never follow symlinks. Stop at a fixed bound on large trees.
        $trees = [$plugin,$root.'/.mfa/runtime',$root.'/.mfa/dependencies'];
        foreach ($trees as $tree) {
            if (!file_exists($tree) && !is_link($tree)) continue;
            $addParents($tree,true);
            if (realpath($tree)!==$tree || !is_dir($tree)) continue;
            try {
                $count=0;
                $entries=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tree,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::SELF_FIRST);
                foreach ($entries as $entry) {
                    if (count($paths)>=$limit) {
                        $manual=true; $issues[]=['path'=>$tree,'reason'=>'limit','owner'=>'—','mode'=>'—'];
                        break;
                    }
                    $path=$entry->getPathname();
                    $paths[$path]=$entry->isDir()&&!$entry->isLink();
                    $count++;
                }
            } catch (Throwable $e) {
                $manual=true; $issues[]=['path'=>$tree,'reason'=>'unreadable','owner'=>'—','mode'=>'—'];
            }
        }
        foreach ($paths as $path=>$directory) {
            $checked++;
            clearstatcache(true,$path);
            $stat=@lstat($path);
            if (!is_array($stat) || realpath($path)!==$path
                || ($stat['mode']&0170000)!==($directory?0040000:0100000)
                || (!$directory && $stat['nlink']!==1)) {
                $manual=true;
                $issues[]=['path'=>$path,'reason'=>'structure','owner'=>'—','mode'=>'—'];
                continue;
            }
            $owner=(string)$stat['uid'].':'.(string)$stat['gid'];
            $mode=sprintf('%04o',$stat['mode']&07777);
            // Even a read-only file owned by the web user can be chmod'ed
            // by that user. is_writable additionally detects effective ACLs.
            if ($stat['uid']!==0 || ($stat['mode']&0022)!==0 || is_writable($path)) {
                $issues[]=['path'=>$path,'reason'=>'writable','owner'=>$owner,'mode'=>$mode];
                if (in_array($path,[$root.'/.mfa/transaction',$root.'/.mfa/archives'],true)) {
                    $manual=true;
                }
            }
        }
        // The key stays outside the web tree. Its contents are NEVER read.
        $key='/etc/ilias-mfa/master.key';
        $dir=@lstat(dirname($key)); $file=@lstat($key);
        $checked+=2;
        if (!is_array($dir) || realpath(dirname($key))!==dirname($key) || ($dir['mode']&0170000)!==0040000
            || $dir['uid']!==0 || ($dir['mode']&0027)!==0
            || !is_array($file) || realpath($key)!==$key || ($file['mode']&0170000)!==0100000
            || $file['uid']!==0 || ($file['mode']&0037)!==0 || $file['nlink']!==1 || $file['size']!==32
            || !is_readable($key)) {
            $issues[]=['path'=>$key,'reason'=>'key','owner'=>'—','mode'=>'—'];
            $manual=true;
        }
        return ['checked'=>$checked,'issues'=>$issues,'commands'=>self::commands($root),'manual'=>$manual];
    }

    /** Only display a reference to a trusted external checkout, never run it
     * from this web request or suggest executing a web-owned script as root. */
    private static function commands(string $root): array
    {
        $user = posix_getpwuid(posix_geteuid());
        $web = is_array($user) ? ($user['name'] ?? '') : '';
        if ($web === 'root' || !is_string($web) || preg_match('/\A[a-z_][a-z0-9_-]{0,31}\z/',$web)!==1) return [];
        $script = 'bash /opt/ILIAS10-MFA/MultiFactorAuth/maintenance/harden-permissions.sh';
        $target = escapeshellarg($root).' '.escapeshellarg($web);
        return [$script.' --check '.$target,'systemctl stop httpd php-fpm', 'if [ "$(systemctl show -p LoadState --value ilserver.service)" = loaded ]; then systemctl stop ilserver; fi', $script.' --apply '.$target];
    }

    private static function cell(string $label,string $value): string
    {
        return '<td role="cell"><span class="mfa-diagnostic-mobile-label" aria-hidden="true">'
            .$label.'</span>'.$value.'</td>';
    }

    public static function render(ilMultiFactorAuthPlugin $plugin,string $root): string
    {
        $t=static fn(string $key): string=>self::esc($plugin->txt($key));
        try {
            $pluginPath=dirname(__DIR__);
            $recipes=json_decode((string)@file_get_contents($pluginPath.'/maintenance/recipes.json'),true,64,JSON_THROW_ON_ERROR);
            $version=defined('ILIAS_VERSION_NUMERIC')?ILIAS_VERSION_NUMERIC:'';
            $recipe=$recipes[$version]??[];
            $report=self::inspect($root,$pluginPath,array_merge(array_keys($recipe['files']??[]),array_keys($recipe['boundary']??[])));
            $bad=count($report['issues']);
            $html='<section class="mfa-diagnostic"><h3>'.$t('diagnostic_title').' — '
                .($bad?$t('diagnostic_warning'):$t('diagnostic_ok')).' ('.$report['checked'].')</h3>'
                .'<p>'.$t('diagnostic_scope').'</p>';
            if ($bad) {
                $html.='<div class="alert alert-warning">'.$t('diagnostic_risk').'</div>';
                if ($report['commands']) {
                    $html.='<details><summary>'.$t('diagnostic_script_title').'</summary><p>'.$t('diagnostic_script_trusted').'</p>'
                        .'<p>'.$t('diagnostic_script_check').'</p><pre>'.self::esc($report['commands'][0]).'</pre>'
                        .'<p>'.$t('diagnostic_script_apply').'</p><pre>'.self::esc(implode("\n",array_slice($report['commands'],1))).'</pre>'
                        .'<p>'.$t('diagnostic_script_after').'</p></details>';
                }
                $html.='<p>'.$bad.' '.$t('diagnostic_issues').'</p><div class="table-responsive mfa-diagnostic-table"><table role="table" class="table table-striped">'
                    .'<thead role="rowgroup"><tr role="row"><th scope="col" role="columnheader">'.$t('diagnostic_path').'</th><th scope="col" role="columnheader">'.$t('diagnostic_owner').'</th><th scope="col" role="columnheader">'.$t('diagnostic_mode').'</th><th scope="col" role="columnheader">'.$t('diagnostic_result').'</th></tr></thead><tbody role="rowgroup">';
                foreach (array_slice($report['issues'],0,100) as $issue) {
                    $html.='<tr role="row">'.self::cell($t('diagnostic_path'),self::esc($issue['path']))
                        .self::cell($t('diagnostic_owner'),self::esc($issue['owner']))
                        .self::cell($t('diagnostic_mode'),self::esc($issue['mode']))
                        .self::cell($t('diagnostic_result'),$t('diagnostic_'.$issue['reason'])).'</tr>';
                }
                $html.='</tbody></table></div>';
                if ($bad>100) $html.='<p>'.$t('diagnostic_truncated').'</p>';
                if ($report['manual']) $html.='<p>'.$t('diagnostic_manual').'</p>';
                // The administrator must decide and execute commands locally.
            }
            return $html.'</section>';
        } catch (Throwable $e) {
            return '<p class="alert alert-warning">'.$t('diagnostic_unavailable').'</p>';
        }
    }
}
