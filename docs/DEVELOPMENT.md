# Розробка SecondSeal

Документ для роботи з кодом. Публічний опис плагіна — у `README.md`, інтеграція в теми/форми/REST — у `docs/INTEGRATION.md`.

## Структура

```
secondseal.php               хедер, константи, активаційні хуки, завантаження класів
includes/
  class-plugin.php           boot(), опції, мережеві перевірки, переворот trust epoch при зміні ролей
  class-totp.php             Base32 + HOTP/TOTP (RFC 6238)
  class-atomic.php           міжзапитовий GET_LOCK()-м'ютекс + fresh-читання Transients
  class-crypto.php           AES-256-GCM v2 для секретів (HKDF-домени + AAD)
  class-user.php             методи, секрети, бекап-коди, trust epoch, TTL pending
  class-providers.php        реєстр методів (фільтр secondseal_providers)
  class-mailer.php           email-коди: відправка, cooldown/ліміт, атомарна перевірка
  class-rate-limiter.php     per-user/per-IP лічильники, lockout, ліміт pending/email
  class-auth.php             gate входу, pending-крок, trusted-device cookie
  class-api.php              публічні функції secondseal_*
  class-github-updater.php   опційний GitHub Releases updater (типово вимкнений)
  class-donate.php           Whop / Paymento посилання
providers/                   TOTP, email, static — по класу на метод
admin/
  class-admin.php            меню, список юзерів, налаштування
  class-manager.php          усі POST-дії + спільний UI методів + re-auth
  class-profile.php          статус у профілі + перехід на свою сторінку
  views/                     розмітка
assets/                      адмін-CSS, login-CSS, рендер QR, копіювання промпта
docs/                        цей файл, INTEGRATION.md
tests/                       unit.php (без WP), lab-tests.php (WP), race-worker.php, run-all.php
tools/                       make-assets.py, package.ps1
.github/workflows/           release.yml (тег vX.Y.Z → перевірки → secondseal.zip → GitHub Release)
```

## Ключові рішення

- **Секрети шифруються fail-closed** AES-256-GCM v2, ключ = HKDF-SHA256 від `wp_salt('auth')` (або константи `SECONDSEAL_KEY` із `wp-config.php`) з доменом `secondseal:v2|<context>`, AAD `secondseal:v2|<context>`, де context = `secret:<user_id>`, `pending:<user_id>` або `backup:<user_id>`. Без OpenSSL/при помилці шифрування нічого не записується у відкритому вигляді (`set_secret()` повертає `false`), `plain:` не приймається. Legacy `v1:` читається лише для міграції й одразу перезаписується в `v2:` при першому читанні. Вимога: унікальні `AUTH_KEY`/`AUTH_SALT` у `wp-config.php`, а не в БД.
- **Fail-closed gate:** якщо в `META_METHODS` є метод, але жоден не конфігурується (змінений salt, пошкоджений ciphertext, немає OpenSSL, невалідний email), парольний вхід блокується `WP_Error` `secondseal_config_error` (503), подія `secondseal_config_error` і запис у лог без секретів; 2FA тихо не вимикається.
- **Статичний пароль — bcrypt**, політика: 12–72 байти, без пробілів/whitespace, не дорівнює паролю акаунта. Бекап-коди — HMAC-SHA256 із `user_id` у повідомленні; показ кодується `Crypto` у transient (лише один раз, не plaintext).
- **Атомарність:** `Atomic::run('state', ...)` бере MySQL/MariaDB `GET_LOCK()` на сайт/мережу на коротку критичну секцію; вкладені виклики reentrant. Усередині критичних секцій стан читається свіжим (`Atomic::fresh_transient()`, `User::flush_cache()`), бо WP object cache у процесі може тримати стару копію, поки інший worker уже змінив БД. Це стосується TOTP slice, backup/email-кодів, pending-стану, спроб pending і лічильників rate-limiter.
- **Анти-replay**: останній використаний timeslice зберігається атомарно; код підтвердження enrollment споживає той самий slice, тому не може бути повторений для входу.
- **Другий крок — окремий екран** з токеном у HttpOnly cookie + transient: 5 хв, 5 спроб; одночасно зберігається лише один активний pending на користувача; паралельні POST із одним pending дають максимум одну сесію.
- **Централізований gate** (`authenticate`, пріоритет 30) працює не лише для `wp-login.php`: парольний `wp_signon()`/`wp_authenticate()` поза логін-формою для 2FA-акаунта повертає `WP_Error` `secondseal_2fa_required` без сесії. Application passwords і XML-RPC app passwords звільнені; звичайний пароль XML-RPC для 2FA-акаунта відхиляється (`block_xmlrpc_auth`); WP-CLI/cron — неінтерактивні system-запити. Для кастомних форм є `secondseal_start_challenge()` / `secondseal_check_code()` і фільтр `secondseal_bypass_2fa_gate` лише для інтеграцій, які самі перевірили другий фактор.
- **Адмін-світчі:** `require` (`none`/`administrators`/`all`) — лише нагадування в wp-admin, ніколи не блокує не-enrolled користувачів; ті, хто сам увімкнув 2FA, проходять код. `enforce_roles` (усі ролі увімкнені за замовчуванням) визначає коло дії 2FA; якщо всі ролі користувача не позначені, він поза 2FA (`Providers::enabled_for()` повертає порожньо, gate не питає код, `Manager` не дає вмикати методи/бекап-коди). Фільтри `secondseal_enforce_roles` (перелік ролей) і `secondseal_enforce_for_user` (пер-юзер) перекривають опцію; зміна `enforce_roles` перевертає trust epoch усіх запам'ятаних браузерів. Деталі — `docs/INTEGRATION.md`.
- **Права:** target-дії та екран користувача перевіряють `Manager::can_manage_user()` = `current_user_can('edit_user', $target_id)` + заборона керувати адміністратором без `manage_options` + перевірки super-admin/членства в сайті для multisite. `uninstall.php` проходить усі сайти мережі й видаляє option/transient (через API, щоб скинути й object cache) та user meta.
- **Re-auth:** enable/confirm_totp/disable/reset/backup/static вимагають поточний пароль acting-користувача (`twofactor_password`) на додачу до сесії й nonce; повторна перевірка в `Manager::process()` до виконання дії.
- **Template override ≠ enforcement**: тема/шаблон — лише UI; захист на рівні auth/API. Деталі й приклади — `docs/INTEGRATION.md`.
- **Довіра пристрою** — явний opt-in, типово 30 днів (`secondseal_trust_days`, `0` вимикає), cookie підписана `user_pass` + per-user `trust_epoch`. Reset, disable, re-enroll/enable методу, зміна пароля, зміна `enforce_roles` і «Forget trusted devices» ротують epoch; logout чистить cookie поточного браузера без ротації epoch; цільовий `forget_trusted( $user_id )` не чистить cookie адміністратора.
- **Rate limit / lockout** — per-user (5 невдач / 15 хв) і per-IP (10 / 15 хв; `0` у `secondseal_rate_limit_ip_attempts` вимикає IP-лічильники), експоненційний lockout від 5 хв до 60 хв, ліміт стартів pending (10 на юзера / 20 на IP за 10 хв), email cooldown 60 с з окремою історією відправок (не скидається видаленням коду) і максимум 5 листів / 15 хв. Успішна перевірка очищає user+IP; reset/disable останнього методу чистить user-лічильники, challenge, pending, backup та email-транзиєнти.
- **Pending TOTP secret** має TTL 30 хв (`User::PENDING_TTL`), шифрується разом із timestamp; прострочений або legacy без timestamp чиститься при читанні.
- **Форми не всередині профілю**: `show_user_profile` рендериться всередині `<form id="your-profile">`, тому керування винесено на власну сторінку `profile.php?page=secondseal-profile`. Інакше браузер викидає вкладені `<form>`.
- **`register_activation_hook` на рівні файлу**, не в `plugins_loaded`: під час активації WP підключає файл уже після `plugins_loaded`.
- **Опційний GitHub-updater (`Github_Updater`)** — типово вимкнений, щоб WP.org-збірка не конфліктувала з каталогом. Вмикається константою `SECONDSEAL_GITHUB_UPDATES` або фільтром `secondseal_github_updates_enabled` (лише для GitHub-дистрибуції). Інтеграція — `pre_set_site_transient_update_plugins` + `plugins_api` (без заголовка `Update URI`, інакше WP.org-оновлення вимикаються). Запит до `GET https://api.github.com/repos/<owner>/<repo>/releases/latest` (`secondseal_github_repository` для тестів), `wp_remote_get` з User-Agent, timeout 8 с, кеш у site transient 12 год (помилки 15 хв), ключ включає owner/repo/версію плагіна й скидається після `upgrader_process_complete`. Беруться лише semver-теги `v?X.Y.Z`; не-semver (`Release`) ігноруються; `package` — тільки `.zip`-ассет (пріоритет `secondseal.zip`) з HTTPS `github.com`/`githubusercontent.com`, без fallback на zipball (він розпаковується в `secondseal-<tag>/`). Захист від циклу: якщо після спроби оновлення `Version` на диску не досягла цільової, версія блокується і пишеться лог. Якщо WP.org уже пропонує новішу версію, вона не перекривається. Публічний API без токенів/секретів.
- **Release-процес:** `tools/package.ps1` збирає zip із коренем `secondseal/` без `.git`, `.github`, `tests`, `docs`, `tools`, `assets-src`; `.github/workflows/release.yml` на push тегу `vX.Y.Z` перевіряє відповідність `Version`/`SECONDSEAL_VERSION`/`Stable tag`, запускає `tests/run-all.php`, збирає `secondseal.zip` і публікує GitHub Release з ассетом. Старий реліз `Release`/`1.0.2` без ассета оновлювач ігнорує.

## Перевірки

```powershell
# синтаксис (усі PHP-файли)
Get-ChildItem -Recurse -Filter *.php | ForEach-Object { php -l $_.FullName }

# unit-перевірки без WordPress (TOTP RFC 6238, Base32, Crypto v2/AAD/fail-closed, pure-хелпери GitHub-updater)
php tests/unit.php

# lint + unit (+ lab, якщо знайдено wp-load.php або задано SECONDSEAL_WP_LOAD)
php tests/run-all.php

# пакет для розповсюдження
.\tools\package.ps1
```

Інтеграційні перевірки (WordPress 6.5+ / PHP 7.4+; перевірено на WP 7.2 / PHP 8.3):

1. Скопіювати папку плагіна в `<wp-content>/plugins/secondseal` і активувати плагін (`wp plugin activate secondseal`).
2. Запустити `php <wp-content>/plugins/secondseal/tests/run-all.php` (або задати `SECONDSEAL_WP_LOAD=/path/to/wp-load.php` для `tests/lab-tests.php`).

`tests/lab-tests.php` перевіряє централізований gate, trusted-device cookie, fail-closed crypto, re-auth/static, opt-in trust, role-scope epoch, uninstall, опційний GitHub-updater (mock HTTP через `pre_http_request`: новіша/та сама/старіша версія, не-semver `Release`, відсутній/недовірений ассет, 500/429/таймаут/невалідний JSON, кеш, захист від циклу, фільтр вимкнення, `plugins_api`), регресію TOTP/backup/email/static/XML-RPC/wp-login і **паралельні** race-кейси: 12 дочірніх PHP-процесів із файловим бар'єром (`tests/race-worker.php`) для однакових TOTP/backup/email-кодів, 12 неправильних спроб і паралельних стартів challenge, а також 12 одночасних HTTP POST із одним pending (TOTP/static/невірний код). Запускати треба саме через `php`, а не `wp eval`, бо WP-CLI є навмисним винятком із gate.

CI-чекліст (без платних сервісів і нових залежностей): `php -l` усіх PHP-файлів → `php tests/run-all.php` на хості → у WordPress-середовищі `php tests/run-all.php` (lint + unit + lab). WPCS/PHPCS у репозиторії не налаштований.

## Переклади

Рядки проходять через стандартні функції перекладу; переклади — через translate.wordpress.org. Файлів `.pot`/локалей у репозиторії немає.

## Реліз

1. Підняти `Version` у `secondseal.php`, `SECONDSEAL_VERSION` і `Stable tag` у `readme.txt`, оновити changelog.
2. Закомітити зміни й запушити тег `vX.Y.Z` (наприклад, `git tag v0.1.5 && git push origin v0.1.5`).
3. GitHub Actions (`.github/workflows/release.yml`) перевіряє, що тег = версії плагіна, запускає `php tests/run-all.php`, збирає `secondseal.zip` через `tools/package.ps1` (корінь `secondseal/`, без tests/docs/.github/tools/assets-src) і створює GitHub Release з ассетом `secondseal.zip`.
4. Вручну zip можна зібрати так: `.\tools\package.ps1 -Output secondseal.zip`.

WP.org-збірка оновлюється через каталог WordPress.org (GitHub-updater типово вимкнений). GitHub-дистрибуція вмикає його константою `SECONDSEAL_GITHUB_UPDATES` або фільтром `secondseal_github_updates_enabled`; старі релізи з не-semver тегом (`Release`/1.0.2) або без `secondseal.zip` ігноруються. Не створювати тегів/релізів без рішення власника.
