#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
php -r 'if (PHP_VERSION_ID < 80200) {fwrite(STDERR,"PHP 8.2+ requis\n"); exit(1);}'
find MultiFactorAuth -type f \( -name '*.php' -o -name '*.php.txt' \) ! -path '*/sql/dbupdate.php' -print0 | xargs -0 -n1 php -l
php -l tests/test-email-otp.php
php tests/test-email-otp.php
php -l tests/test-personal-opt-in.php
php tests/test-personal-opt-in.php
php -l tests/test-method-choice-view.php
php tests/test-method-choice-view.php
