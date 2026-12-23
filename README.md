# mlmmj-admin

A small web panel for [mlmmj](https://codeberg.org/mlmmj/mlmmj) mailing lists:
subscribers (list, add, remove), the bounce log written by
`mlmmj-bounce-logger.py` and mlmmj's own bounce records.

Provided as is, under the MIT license: no support and no issue tracker.
The code is short and commented, adapt it as you like.

## How it works

```
browser --HTTPS--> Apache --socket--> PHP-FPM pool "mlmmj-admin" (user mail)
                                         |-- saslauthd                password check
                                         |-- /etc/mlmmj-admin/users   who may log in, which lists
                                         `-- mlmmj-admin-helper.py --> /var/spool/mlmmj
```

- **Passwords are the system accounts'**, checked by saslauthd: the same ones
  used for SMTP AUTH. No password or hash is stored anywhere in the panel.
- **`/etc/mlmmj-admin/users` decides who may log in** and which lists each
  user manages. A name that is not there never reaches saslauthd.
- **The panel has its own PHP-FPM pool**, running as the owner of the mlmmj
  spool (normally `mail`), with its own `open_basedir`. No sudo is involved.
- **The helper does all the spool work** and accepts only names of existing
  lists, so no path outside the spool can be built.

## Security

| Measure | Why |
|---|---|
| saslauthd, no stored passwords | nothing to steal in the web directory |
| users file checked first | the panel cannot be used to guess the passwords of accounts that are not enabled |
| own pool, own `open_basedir` | PHP reads only the panel, its users file and its sessions |
| sessions outside the web directory | session files cannot be listed or fetched |
| own cookie `MLMMJADMIN`, limited to the panel's path, strict mode, new id at login | no clash with other PHP applications on the same host, no session fixation |
| CSRF token on every form | no actions triggered from other sites |
| 2 seconds delay and a log line on failed logins | slows guessing, and the line can feed fail2ban |

Failed logins are logged as:

```
mlmmj-admin: login failed for "name" from 192.0.2.10
```

in the PHP error log, which is syslog when `error_log = syslog`.
Serve the panel over HTTPS only.

## Requirements

- mlmmj 1.4 or later
- PHP 7.4 or later with PHP-FPM
- Python 3.7 or later
- saslauthd (Cyrus SASL) working for the accounts that will log in
- Apache 2.4 with `mod_proxy_fcgi`
- optional: `mlmmj-bounce-logger.py` for the bounce log tab, described in
  [mlmmj: what the documentation does not tell you](https://rootlinux.it/mlmmj.htm)

## Files

| File | Goes to |
|---|---|
| `index.php` | the web directory, for example `/srv/mlmmj-admin/` |
| `config.php.dist` | the web directory, as `config.php` |
| `mlmmj-admin-helper.py` | `/usr/local/bin/` |
| `examples/users` | `/etc/mlmmj-admin/users` |
| `examples/php-fpm-mlmmj-admin.conf` | the PHP-FPM pool directory |
| `examples/apache-mlmmj-admin.conf` | the Apache configuration |

Only `index.php` and `config.php` go into the web directory.

## Install

The paths are those of PHP built from source in `/usr/local`. With the
Debian packages, pools live in `/etc/php/8.x/fpm/pool.d/` and sockets in
`/run/php/`.

1. **Helper**

   ```
   install -m 755 mlmmj-admin-helper.py /usr/local/bin/
   su -s /bin/sh mail -c '/usr/local/bin/mlmmj-admin-helper.py lists'   # JSON list of your lists
   ```

2. **Web directory**

   ```
   mkdir -p /srv/mlmmj-admin
   cp index.php /srv/mlmmj-admin/
   cp config.php.dist /srv/mlmmj-admin/config.php
   chmod 644 /srv/mlmmj-admin/*.php
   ```

3. **Users file** - one line per user, see `examples/users`

   ```
   mkdir -p /etc/mlmmj-admin
   cp examples/users /etc/mlmmj-admin/users      # then put your own names in it
   chown root:mail /etc/mlmmj-admin /etc/mlmmj-admin/users
   chmod 750 /etc/mlmmj-admin
   chmod 640 /etc/mlmmj-admin/users
   ```

4. **Sessions**

   ```
   mkdir -p /var/lib/mlmmj-admin/sessions
   chown -R mail:mail /var/lib/mlmmj-admin
   chmod 700 /var/lib/mlmmj-admin/sessions
   ```

5. **PHP-FPM pool** - copy `examples/php-fpm-mlmmj-admin.conf` and set
   `listen.owner` and `listen.group` to the `User` and `Group` of Apache.
   `user` is who PHP runs as (the spool owner), `listen.owner` is who may
   connect (Apache): do not swap them.

   ```
   php-fpm -t && kill -USR2 $(cat /usr/local/var/run/php-fpm.pid)    # or: systemctl reload php-fpm
   ls -l /usr/local/var/run/php-fpm-mlmmj-admin.sock                 # owned by Apache's user
   ```

6. **Apache** - add `examples/apache-mlmmj-admin.conf`, adapted. The
   `<Directory>` block is what sends the panel to its own pool, even when
   another virtual host also serves that directory.

   ```
   apachectl -t && apachectl graceful
   ```

7. **saslauthd** - the pool user must be able to open its socket. On Debian
   the socket directory is often `710 root:sasl`:

   ```
   testsaslauthd -u name -p password -s smtp      # 0: OK "Success."
   ls -ld /run/saslauthd
   adduser mail sasl                              # only if the directory is not readable by mail
   ```

   With `saslauthd -a pam`, `saslauthd_service` in `config.php` is the PAM
   service used: `smtp` gives the panel the same rules as SMTP AUTH.

8. **Check** - log in, then while the page is open:

   ```
   ps -eo user,args | grep '[p]ool mlmmj-admin'   # mail  php-fpm: pool mlmmj-admin
   ```

   With `pm = ondemand` the pool has no processes while nobody uses it.

## Troubleshooting

| Symptom | Cause |
|---|---|
| "Invalid credentials" with the right password | the name is not in the users file, or the pool cannot read it: wrong pool `user`, or `/etc/mlmmj-admin` missing from `open_basedir`. `su -s /bin/sh mail -c 'cat /etc/mlmmj-admin/users'` must work |
| "CSRF error" at login | the sessions directory is not writable by the pool, or the browser kept an old page or cookie: reload, or clear the site's cookies |
| logged in, but no lists | the helper cannot be run, or cannot read the spool as the pool user |
| 503 or "Service unavailable" | Apache cannot open the pool socket: `listen.owner` is not Apache's user |
| the panel works under one host name and not under another | the `<Directory>` block is missing, so that host runs the panel in its default pool |

## License

MIT, see `LICENSE`.
