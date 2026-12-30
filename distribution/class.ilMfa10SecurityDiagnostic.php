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
        $commands = [];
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
        $covered = [];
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
                    $covered[$path]=$tree;
                    $count++;
                }
            } catch (Throwable $e) {
                $manual=true; $issues[]=['path'=>$tree,'reason'=>'unreadable','owner'=>'—','mode'=>'—'];
            }
        }
        $treeIssues=[];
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
                if (isset($covered[$path])) $treeIssues[$covered[$path]]=true;
                elseif (in_array($path,[$root.'/.mfa/transaction',$root.'/.mfa/archives'],true)) {
                    // A private journal/archives may contain originals with
                    // deliberate metadata. Avoid recursive permission advice.
                    $manual=true;
                    $quoted=escapeshellarg($path);
                    $commands[]='find -P '.$quoted.' -xdev -type d -exec chown root -- {} +';
                    $commands[]='find -P '.$quoted.' -xdev -type f -exec chown root -- {} +';
                    $commands[]='find -P '.$quoted.' -xdev \( -type d -o -type f \) -exec chmod go-w -- {} +';
                    $commands[]='chmod 0700 -- '.$quoted;
                } else {
                    $commands[]='chown --no-dereference root -- '.escapeshellarg($path);
                    $commands[]='chmod go-w -- '.escapeshellarg($path);
                }
            }
        }
        foreach (array_keys($treeIssues) as $tree) {
            $quoted=escapeshellarg($tree);
            $commands[]='find -P '.$quoted.' -xdev -type d -exec chown root -- {} +';
            $commands[]='find -P '.$quoted.' -xdev -type f -exec chown root -- {} +';
            $commands[]='find -P '.$quoted.' -xdev \\( -type d -o -type f \\) -exec chmod go-w -- {} +';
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
        return ['checked'=>$checked,'issues'=>$issues,'commands'=>array_values(array_unique($commands)),'manual'=>$manual];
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
            $html='<details'.($bad?' open':'').'><summary>'.$t('diagnostic_title').' — '
                .($bad?$t('diagnostic_warning'):$t('diagnostic_ok')).' ('.$report['checked'].')</summary>'
                .'<p>'.$t('diagnostic_scope').'</p>';
            if ($bad) {
                $html.='<div class="alert alert-warning">'.$t('diagnostic_risk').'</div>'
                    .'<p>'.$bad.' '.$t('diagnostic_issues').'</p><div class="table-responsive"><table class="table table-striped">'
                    .'<thead><tr><th>'.$t('diagnostic_path').'</th><th>'.$t('diagnostic_owner').'</th><th>'.$t('diagnostic_mode').'</th><th>'.$t('diagnostic_result').'</th></tr></thead><tbody>';
                foreach (array_slice($report['issues'],0,100) as $issue) {
                    $html.='<tr><td>'.self::esc($issue['path']).'</td><td>'.self::esc($issue['owner']).'</td><td>'.self::esc($issue['mode']).'</td><td>'.$t('diagnostic_'.$issue['reason']).'</td></tr>';
                }
                $html.='</tbody></table></div>';
                if ($bad>100) $html.='<p>'.$t('diagnostic_truncated').'</p>';
                if ($report['manual']) $html.='<p>'.$t('diagnostic_manual').'</p>';
                // Suppress recursive commands when inventory cannot be fully
                // inspected (links, unknown files, traversal limit).
                if (!$report['manual'] && $report['commands']) {
                    $html.='<p>'.$t('diagnostic_commands').'</p><pre>'.self::esc(implode("\n",$report['commands'])).'</pre>';
                } elseif ($report['commands']) {
                    $html.='<p>'.$t('diagnostic_review_commands').'</p><pre>'.self::esc(implode("\n",$report['commands'])).'</pre>';
                }
                // The administrator must decide and execute commands locally.
            }
            return $html.'</details>';
        } catch (Throwable $e) {
            return '<p class="alert alert-warning">'.$t('diagnostic_unavailable').'</p>';
        }
    }
}
