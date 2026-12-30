#!/usr/bin/env bash
# Run from a verified, administrator-owned checkout OUTSIDE the webroot.
# No PHP from the target, database statements, key contents or service restarts.
set -Eeuo pipefail
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
fail() { printf 'REFUS / REFUSED: %s\n' "$*" >&2; exit 1; }
trap 'printf "Erreur / Error: line %s. If applying, keep services stopped and inspect the backup.\n" "$LINENO" >&2' ERR

[[ $# -eq 3 && ( $1 == --check || $1 == --apply ) ]] || fail "Usage: bash harden-permissions.sh --check|--apply /var/www/ilias apache"
action=$1
root=$2
web=$3
[[ $EUID -eq 0 ]] || fail "Run as root, not as the web account."
[[ $root =~ ^/[A-Za-z0-9._/-]+$ && $root != / && $(realpath -e -- "$root") == "$root" && -d $root ]] || fail "Invalid or linked ILIAS root."
[[ $web =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] && [[ $(id -u "$web") -ne 0 && $(id -gn "$web") == "$web" ]] || fail "Invalid web user/group."
plugin="$root/public/Customizing/global/plugins/Services/Authentication/AuthenticationHook/MultiFactorAuth"
base="$root/.mfa"
keydir=/etc/ilias-mfa
key=$keydir/master.key

secure_external() {
    local p=$1 owner mode
    while :; do
        [[ $(realpath -e -- "$p") == "$p" && ! -L $p ]] || fail "Linked or missing external path: $p"
        read -r owner mode < <(stat -c '%u %a' -- "$p")
        [[ $owner == 0 ]] && (( (8#$mode & 0022) == 0 )) || fail "External path not protected: $p"
        [[ $p == / ]] && break
        p=$(dirname -- "$p")
    done
}
# The script itself must come from a trusted checkout, not the web tree.
source_script=$(realpath -e -- "$0")
[[ $source_script != "$root"/* ]] || fail "Use the trusted checkout outside ILIAS."
secure_external "$source_script"
secure_external "$(dirname -- "$root")"
secure_external /etc
source_plugin=$(dirname -- "$(dirname -- "$source_script")")
[[ -f $source_plugin/plugin.php && -f $source_plugin/maintenance/recipes.json ]] || fail "Missing trusted package next to the script."
# Reject an unprotected checkout before using it as a comparison source.
source_bad=$(find -P "$source_plugin" \( -type l -o ! -user root -o -perm /022 -o \( ! -type d -a ! -type f \) \) -print -quit)
[[ -z $source_bad ]] || fail "Unprotected checkout entry: $source_bad"
[[ -f $root/ilias_version.php ]] && grep -Eq '^[[:space:]]*const[[:space:]]+ILIAS_VERSION_NUMERIC[[:space:]]*=[[:space:]]*"(10\.2|10\.12)"[[:space:]]*;' "$root/ilias_version.php" || fail "ILIAS 10.2 or 10.12 required."
[[ -d $base/transaction && -d $base/runtime && -f $base/maintenance.lock ]] || fail "Prepare and install MFA first; active journal/runtime required."

if [[ $action == --apply ]]; then
    for service in httpd php-fpm; do
        [[ $(systemctl show -p LoadState --value "$service") == loaded && $(systemctl show -p ActiveState --value "$service") == inactive ]] || fail "Stop $service before applying."
    done
    # ILIAS Java-Server/Lucene is optional, but also runs under Apache in
    # common installations. Do not stop or start any service automatically.
    load=$(systemctl show -p LoadState --value ilserver.service) || [[ $load == not-found ]] || fail "Cannot inspect ilserver.service."
    if [[ $load == loaded ]]; then
        [[ $(systemctl show -p ActiveState --value ilserver.service) == inactive ]] || fail "Stop ilserver.service before applying (systemctl stop ilserver)."
    elif [[ $load != not-found ]]; then
        fail "Cannot qualify ilserver.service (LoadState: $load)."
    fi
    # Prevent a concurrent web-account maintenance/cron process from changing targets.
    if pgrep -u "$web" >/dev/null; then
        printf 'Remaining processes / processus restants (no command arguments):\n' >&2
        ps -u "$web" -o pid,ppid,stat,etime,comm >&2 || true
        printf 'Identify each service with: cat /proc/PID/cgroup\n' >&2
        fail "Stop remaining processes of $web (cron/workers included)."
    else
        rc=$?; [[ $rc == 1 ]] || fail "Cannot inspect processes of $web."
    fi
fi

declare -A targets=()
add() {
    local p=$1 kind=$2
    # Reject unexpected filename characters before using any associative index.
    [[ $p =~ ^/[A-Za-z0-9._+@/-]+$ ]] || fail "Unexpected filename; manual review required: $p"
    [[ ! -L $p && $(realpath -e -- "$p") == "$p" ]] || fail "Missing path or symbolic link: $p"
    if [[ $kind == *_d ]]; then
        [[ -d $p ]] || fail "Not a directory: $p"
    else
        [[ -f $p && $(stat -c %h -- "$p") == 1 ]] || fail "Not a regular single-link file: $p"
    fi
    targets["$p"]=$kind
}
add_parents() {
    local p=$1
    while [[ $p == "$root" || $p == "$root"/* ]]; do
        add "$p" public_d
        [[ $p == "$root" ]] && break
        p=$(dirname -- "$p")
    done
}
add_file() { add_parents "$(dirname -- "$1")"; add "$1" public_f; }

# Exact diagnostic scope: six patched and six unchanged reference files.
native=(
    ilias_version.php composer.json vendor/composer/vendor/autoload.php
    components/ILIAS/Authentication/classes/class.ilAuthSession.php
    components/ILIAS/Authentication/classes/class.ilAuthUtils.php
    components/ILIAS/Authentication/classes/class.ilAuthStatus.php
    components/ILIAS/Authentication/classes/class.ilAuthModeDetermination.php
    components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderDatabase.php
    components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderFactory.php
    components/ILIAS/Authentication/classes/Frontend/class.ilAuthFrontend.php
    components/ILIAS/Authentication/classes/Frontend/class.ilAuthFrontendHTTP.php
    components/ILIAS/Authentication/classes/class.ilObjAuthSettingsGUI.php
    components/ILIAS/Init/classes/class.ilStartUpGUI.php
    components/ILIAS/Init/classes/class.ilInitialisation.php
    components/ILIAS/User/classes/Settings/class.ilPersonalSettingsGUI.php
)
for p in "${native[@]}"; do add_file "$root/$p"; done
add_parents "$base"
add "$base/maintenance.lock" private_f

# Retain the native maintenance lock throughout apply (no lock creation).
if [[ $action == --apply ]]; then
    exec 9< "$base/maintenance.lock"
    flock -n -x 9 || fail "MFA maintenance already running."
fi


inventory=$(mktemp /tmp/mfa-permissions.XXXXXXXX)
trap 'rm -f -- "$inventory"' EXIT
tree() {
    local dir=$1 type=$2 p device
    add_parents "$(dirname -- "$dir")"
    add "$dir" "${type}_d"
    device=$(stat -c %d -- "$dir")
    # Refuse nested mounts, including bind mounts, and all links/special files.
    local mounts mount
    mounts=$(findmnt -rn -o TARGET)
    while IFS= read -r mount; do
        [[ $mount != "$dir" && $mount != "$dir"/* ]] || fail "Mounted subtree: $mount"
    done <<< "$mounts"
    find -P "$dir" -xdev -print0 > "$inventory"
    while IFS= read -r -d '' p; do
        [[ $(stat -c %d -- "$p") == "$device" ]] || fail "Other filesystem: $p"
        if [[ -d $p && ! -L $p ]]; then add "$p" "${type}_d"; else add "$p" "${type}_f"; fi
        (( ${#targets[@]} <= 100000 )) || fail "Inventory too large."
    done < "$inventory"
}
tree "$plugin" public
tree "$base/runtime" public
tree "$base/dependencies" public
tree "$base/transaction" private
if [[ -e $base/archives || -L $base/archives ]]; then tree "$base/archives" private; fi
# Do not take ownership of an unknown key or replace it. Validate its identity
# and format, preserve all 32 bytes; only tighten group and mode.
add "$keydir" key_d
add "$key" key_f
[[ $(stat -c %u -- "$keydir") == 0 && $(stat -c %u -- "$key") == 0 && $(stat -c %s -- "$key") == 32 ]] || fail "Key not root-owned or invalid size; manual recovery required."

# Artifact tree and plugin source are not run. Compare installed package only
# to the trusted checkout. composer.lock is locally generated by Composer.
diff -qr --no-dereference --exclude=composer.lock -- "$source_plugin" "$plugin" || fail "Installed package differs from the trusted checkout."

printf 'ILIAS: %s\nWEB: %s\nPaths / chemins: %s\n' "$root" "$web" "${#targets[@]}"
printf 'Scope: native authentication paths, MFA plugin, runtime, dependencies, transaction, archives, key metadata.\n'
printf 'Excluded: ILIAS uploads/data/cache/logs, artifacts, composer-home, unrelated native files.\n'
if [[ $action == --check ]]; then
    printf 'CHECK OK — aucun droit modifie / no permissions changed. Back up, verify source integrity, isolate and stop services before --apply.\n'
    exit 0
fi
# All entries were validated before the first change. No content/mtime writes.
# Keep services stopped on any error; this is not a transactional rollback.
# Code directories remain traversable; private directories are restricted to root.
for p in "${!targets[@]}"; do
    case "${targets[$p]}" in
        public_d) owner="root:$web"; mode=0755 ;;
        public_f)
            owner="root:$web"; mode=0644
            old=$(stat -c %a -- "$p")
            if (( (8#$old & 0111) != 0 )); then mode=0755; fi ;;
        private_d) owner=root:root; mode=0700 ;;
        private_f) owner=root:root; mode=0600 ;;
        key_d) owner="root:$web"; mode=0750 ;;
        key_f) owner="root:$web"; mode=0640 ;;
        *) fail "Unknown target class." ;;
    esac
    chown --no-dereference "$owner" -- "$p"
    chmod "$mode" -- "$p"
done
for p in "${!targets[@]}"; do
    case "${targets[$p]}" in
        public_d|key_d) runuser -u "$web" -- test -x "$p" || fail "Web cannot traverse: $p" ;;
        public_f|key_f) runuser -u "$web" -- test -r "$p" || fail "Web cannot read: $p" ;;
    esac
    if runuser -u "$web" -- test -w "$p"; then fail "Web can still write: $p"; fi
done
printf 'APPLY OK — permissions durcies, services toujours arretes. Check mfa:status as root using the protected package, then restart manually.\n'
