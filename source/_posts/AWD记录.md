---
title: AWD防护和攻击
date: 2025-08-03 22:50:58
cover: /images/1.JPG
description: "记录 AWD 比赛中的防护操作，包括 Linux 与 MySQL 加固、网站和数据库备份、主机巡检及 WebShell 排查。"
categories:
  - CTF
tags:

  - AWD
---

## AWD手册

### Defense

#### 修改ssh服务器密码

如果密码是弱密码，修改自己服务器密码。

```bash
passwd
```

然后给新密码即可，请一定使用强密码。

```txt
/~potatocatisthebest!@#--**
```

补充：修改指定用户的密码，前提是你有权限

```bash
sudo passwd 用户名
```

#### 修改mysql密码

数据库配置信息一般可以通过如config.php/web.conf等文件获取。

如果你的mysql是弱密码，建议你可以改下密码。

**-p后面不要直接跟你的密码**，因为命令会留在history里面，这样可以防止泄露。

```bash
#登录 mysql 终端，运行：
mysql -u 用户名 -p
#或者
mysql -h 127.0.0.1 -P 3306 -u root -p
#提示你。输入密码即可
mysql>ALTER USER 'root'@'localhost' IDENTIFIED BY '你的新密码';
```

#### 网站备份

**！！备份请不要存在服务器上，存在本地！**

一般来说是/var/www/html下有源码，你需要备份打包，若你服务器被攻陷，好使用备份重置自己的服务器。

打包

```bash
cd /var/www/html
tar -cvf web.tar *
#或者
zip -q -r web.zip /var/www/html
```

备份

```bash
mv web.tar /tmp
#或者
mv web.zip /home/xxx
```

解压

```bash
tar -xvf web.tar -c /var/www/html
#或者
unzip web.zip -d /var/www/html
```

#### 数据备份

**！！备份请不要存在服务器上，存在本地！**

备份指定数据库：

```bash
mysqldump –u username –p password databasename > bak.sql
```

备份所有数据库：

```bash
mysqldump –all -databases > bak.sql
```

导入数据库：

```bash
mysql –u username –p password database < bak.sql
```

#### 修改网站的弱密码

从网站页面或者源码找到后台页面。

#### 信息收集

一键输出进程，服务，用户等信息的脚本

```bash
sh awd-baseline.sh         # 简洁输出
sh awd-baseline.sh --full  # 完整输出
```

脚本内容

```sh
#!/bin/sh

export LC_ALL=C

usage() {
    printf '%s\n' \
        'Usage: sh awd-baseline.sh [options]' \
        '' \
        'Print a read-only service baseline for the current Linux host.' \
        '  --full              Show the full inventory, including processes and paths.' \
        '  --service NAME      Include details for a systemd service. Repeatable.' \
        '  --path PATH         Include metadata for a local path. Repeatable.' \
        '  --check-url URL     Make one GET to 127.0.0.1 or [::1]. Requires curl.' \
        '  -h, --help          Show this help.'
}

die() {
    printf 'Error: %s\n' "$1" >&2
    exit 1
}

valid_check_url() {
    case $1 in
        http://*|https://*) ;;
        *) return 1 ;;
    esac
    case $1 in
        *[[:space:]]*|*\?*|*\#*) return 1 ;;
    esac
    authority=${1#*://}
    authority=${authority%%/*}
    case $authority in
        127.0.0.1|'[::1]') return 0 ;;
        127.0.0.1:*|'[::1]':*) port=${authority##*:} ;;
        *) return 1 ;;
    esac
    case $port in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "${#port}" -le 5 ] && [ "$port" -gt 0 ] && [ "$port" -le 65535 ]
}

check_url=
full_output=0
extra_services=
remaining=$#
# Append each requested path after the unprocessed options to preserve spaces.
while [ "$remaining" -gt 0 ]; do
    case $1 in
        --full)
            full_output=1
            shift
            remaining=$((remaining - 1))
            ;;
        --service|--path|--check-url)
            [ "$remaining" -ge 2 ] || die "$1 requires a value"
            case ${2-} in ''|--*) die "$1 requires a value" ;; esac
            option=$1
            value=$2
            shift 2
            remaining=$((remaining - 2))
            case $option in
                --service)
                    case $value in
                        [!a-zA-Z0-9]*|*[!a-zA-Z0-9_.@:-]*) die 'Invalid service name' ;;
                    esac
                    case $value in *.service) ;; *) value=$value.service ;; esac
                    extra_services="$extra_services $value"
                    ;;
                --path)
                    case $value in -*) value=./$value ;; esac
                    set -- "$@" "$value"
                    ;;
                --check-url)
                    valid_check_url "$value" ||
                        die '--check-url requires an HTTP(S) loopback URL without a query or fragment'
                    check_url=$value
                    ;;
            esac
            ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $1 (see --help)" ;;
    esac
done

has() {
    command -v "$1" >/dev/null 2>&1
}

use_timeout=0
if has timeout && timeout 1 sh -c ':' >/dev/null 2>&1; then
    use_timeout=1
fi

bounded() {
    if [ "$use_timeout" -eq 1 ]; then timeout 8 "$@"; else "$@"; fi
}

try() {
    has "$1" && bounded "$@" 2>/dev/null
}

run() {
    if has "$1"; then
        bounded "$@" || printf '[%s exited with status %s]\n' "$1" "$?"
    else
        printf '[Unavailable: %s]\n' "$1"
    fi
}

section() {
    printf '\n== %s ==\n' "$1"
}

print_listing() (
    if [ -z "$2" ]; then
        printf '(None reported)\n'
    elif [ "$full_output" -eq 1 ]; then
        printf '%s\n' "$2"
    else
        printf '%s\n' "$2" | (
            count=0
            while IFS= read -r line; do
                [ -n "$line" ] || continue
                count=$((count + 1))
                if [ "$count" -le "$1" ]; then printf '%s\n' "$line"; fi
            done
            if [ "$count" -gt "$1" ]; then
                printf '... %s more (--full)\n' "$((count - $1))"
            fi
        )
    fi
)

address_inventory() (
    if addresses=$(try ip -br address); then
        print_listing 4 "$addresses"
    elif addresses=$(try ip address show); then
        if [ "$full_output" -eq 0 ] && has awk; then
            addresses=$(printf '%s\n' "$addresses" | awk '
                /^[0-9]+: / { device = $2; sub(/:$/, "", device) }
                $1 == "inet" || $1 == "inet6" { print device, $2 }
            ')
        fi
        print_listing 4 "$addresses"
    elif addresses=$(try hostname -I) || addresses=$(try ifconfig -a); then
        print_listing 4 "$addresses"
    else
        printf '[Address information unavailable]\n'
    fi
)

proc_sockets() {
    set --
    for table in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do
        if [ -r "$table" ]; then set -- "$@" "$table"; fi
    done
    [ "$#" -gt 0 ] || return 1
    try awk '
        function decimal(hex,    n, i, digit) {
            hex = toupper(hex)
            for (i = 1; i <= length(hex); i++) {
                digit = index("0123456789ABCDEF", substr(hex, i, 1)) - 1
                n = 16 * n + digit
            }
            return n
        }
        FNR == 1 { next }
        FILENAME ~ /tcp6?$/ && $4 != "0A" { next }
        FILENAME ~ /udp6?$/ && $4 != "07" { next }
        {
            split($2, address, ":")
            port = decimal(address[2])
            protocol = FILENAME
            sub(/^.*\//, "", protocol)
            if (port > 0) print protocol, port
        }
    ' "$@"
}

socket_inventory() (
    if sockets=$(try ss -lntup) || sockets=$(try ss -lntu); then
        if [ "$full_output" -eq 0 ] && has awk; then
            sockets=$(printf '%s\n' "$sockets" | awk '
                NF >= 6 && ($1 == "tcp" || $1 == "udp") {
                    owner = ""
                    if (match($0, /\("[^"]+",pid=[0-9]+/)) {
                        owner = substr($0, RSTART + 2, RLENGTH - 2)
                        sub(/",pid=/, " pid=", owner)
                    }
                    printf "%-4s %-22s %s\n", $1, $5, owner
                }
            ')
        fi
        print_listing 8 "$sockets"
    elif sockets=$(try netstat -lntup) || sockets=$(try netstat -lntu); then
        print_listing 8 "$sockets"
    elif sockets=$(proc_sockets); then
        printf '(Port numbers from /proc, process names unavailable)\n'
        print_listing 8 "$sockets"
    else
        printf '[Listening socket information unavailable]\n'
    fi
)

process_inventory() (
    if processes=$(try ps -eo pid,ppid,user:24,comm) ||
        processes=$(try ps -o pid,ppid,user,comm); then
        print_listing 8 "$processes"
        return
    fi

    set --
    for status in /proc/[0-9]*/status; do
        if [ -r "$status" ]; then set -- "$@" "$status"; fi
    done
    if [ "$#" -gt 0 ] && has awk; then
        printf 'PID PPID UID NAME\n'
        run awk '
            FNR == 1 { name = pid = ppid = "" }
            $1 == "Name:" { sub(/^Name:[[:space:]]*/, ""); name = $0 }
            $1 == "Pid:" { pid = $2 }
            $1 == "PPid:" { ppid = $2 }
            $1 == "Uid:" && pid != "" { print pid, ppid, $2, name }
        ' "$@"
    else
        printf '[Process information unavailable]\n'
    fi
)

service_inventory() (
    if listed=$(try systemctl --no-pager --plain --no-legend list-units --type=service --state=running) ||
        listed=$(try systemctl --no-pager --no-legend list-units --type=service --state=running); then
        common_units=$(
            printf '%s\n' "$listed" | while read -r unit next rest; do
                case $unit in [a-zA-Z0-9]*) ;; *) unit=$next ;; esac
                case $unit in
                    nginx*.service|apache2*.service|httpd*.service|caddy*.service|lighttpd*.service|\
                    php*fpm*.service|mysql*.service|mariadb*.service|postgresql*.service|redis*.service|\
                    mongodb*.service|mongod.service|tomcat*.service|gunicorn*.service|uwsgi*.service|\
                    docker.service|containerd.service|podman.service|supervisor*.service|ssh.service|sshd.service)
                        printf '%s\n' "$unit"
                        ;;
                esac
            done
        )
        # Unit names are whitespace-delimited and should not expand as globs.
        set -f
        set -- $extra_services
        if [ "$full_output" -eq 1 ]; then
            print_listing 5 "$listed"
            set -- "$@" $common_units
        else
            print_listing 5 "$common_units"
        fi
        if [ "$#" -gt 0 ]; then
            section 'Selected systemd service details'
            properties=Id,LoadState,ActiveState,SubState,MainPID,User,Group,FragmentPath,WorkingDirectory,LogsDirectory,StandardOutput,StandardError
            run systemctl --no-pager --property="$properties" show "$@"
        fi
    elif listed=$(try rc-status); then
        print_listing 5 "$listed"
    else
        printf '[No systemd or OpenRC service listing available]\n'
    fi
)

path_inventory() {
    if [ "$full_output" -eq 1 ]; then
        for path in /var/www /var/www/html /srv/www /usr/share/nginx/html \
            /etc/nginx /etc/apache2 /etc/httpd /etc/caddy /etc/php /etc/php-fpm.d \
            /etc/mysql /etc/my.cnf /etc/postgresql /etc/redis \
            /var/log/nginx /var/log/apache2 /var/log/httpd /var/log/php-fpm \
            /var/log/mysql /var/log/mariadb /var/log/postgresql /var/log/redis \
            /var/log/auth.log /var/log/secure /var/log/journal; do
            if [ -e "$path" ] || [ -L "$path" ]; then set -- "$@" "$path"; fi
        done
    fi
    if [ "$#" -eq 0 ]; then
        printf '(No common paths visible. Use --path for a known site or log.)\n'
    elif try stat -c '%n' / >/dev/null; then
        run stat -c '%A (%a) %U:%G | %y | %n' "$@"
    else
        run ls -ld "$@"
    fi
}

os_inventory() {
    [ -r /etc/os-release ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        case $line in
            PRETTY_NAME=*)
                if [ "$full_output" -eq 0 ]; then
                    printf 'OS: %s\n' "${line#PRETTY_NAME=}"
                    break
                fi
                printf '%s\n' "$line"
                ;;
            ID=*|VERSION_ID=*)
                if [ "$full_output" -eq 1 ]; then printf '%s\n' "$line"; fi
                ;;
        esac
    done < /etc/os-release
}

if kernel=$(try uname -s); then
    [ "$kernel" = Linux ] || die 'Run this script on the Linux host you want to document'
fi

printf 'AWD Linux service baseline\n'
if ! host_name=$(try hostname); then
    host_name=unknown
    if [ -r /proc/sys/kernel/hostname ]; then
        IFS= read -r host_name < /proc/sys/kernel/hostname
    fi
fi
printf 'Host: %s\n' "$host_name"

if [ "$full_output" -eq 1 ]; then
    printf 'Collected at: '
    run date '+%Y-%m-%dT%H:%M:%S%z'
    printf 'Kernel: '
    run uname -r
    run id
    os_inventory
    if disks=$(try df -hPl); then printf '%s\n' "$disks"; else run df -P /; fi
else
    printf 'Account: '
    run id -un
    os_inventory
fi

section 'Local network addresses'
address_inventory
section 'Listening sockets'
socket_inventory

if [ "$full_output" -eq 1 ]; then
    section 'Processes (without command-line arguments)'
    process_inventory
fi
section 'Service status'
service_inventory

if [ "$full_output" -eq 1 ] && has docker && [ -S /var/run/docker.sock ]; then
    section 'Running Docker containers on the local socket'
    (unset DOCKER_CONTEXT DOCKER_HOST
     run docker --host unix:///var/run/docker.sock ps \
         --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}')
fi

if [ "$full_output" -eq 1 ]; then
    section 'Common site, configuration and log paths'
    path_inventory "$@"
elif [ "$#" -gt 0 ]; then
    section 'Requested paths'
    path_inventory "$@"
fi

if [ -n "$check_url" ]; then
    section 'Local HTTP baseline (one GET, no redirect follow)'
    printf 'URL: %s\n' "$check_url"
    run curl -q --noproxy '*' --globoff --proto '=http,https' --silent --show-error \
        --connect-timeout 2 --max-time 5 --output /dev/null \
        --write-out 'http_status=%{http_code}\ntime_total_s=%{time_total}\n' -- "$check_url"
fi

if [ "$full_output" -eq 1 ]; then section 'End of collection'; fi
```

#### 查看最近修改的文件

ls -ltR | head -n 10

find /var/www/html -type f -mmin -60 -print

#### 杀死不死马

杀死不死马的方法，查看不死马的进程ID：

\# top | grep httpd

chmod 777 kill.sh

nohup ./kill.sh &

查到ID为 11198 ，根据ID号和webshell名写.sh脚本。

\# vim kill.sh

```sh
#!/bin/bash
while true
do
    kill -9 11198 2>/dev/null
    rm -f .shell.php
done
```

因为是在内存里，所以直接重启php-fpm清空内存，重启之后这个内存里的不断写马的程序就没有了。重启完之后再删马，就不会再生成了。

如果是 Linux，先查 **PHP-FPM 的实际服务名**，再重启。服务名通常是 `php-fpm`、`php8.2-fpm` 或 `php8.3-fpm`。

```bash
systemctl list-units --type=service --all | grep -Ei 'php.*fpm'
```

假设查到的是 `php8.2-fpm.service`，执行：

```bash
sudo systemctl restart php8.2-fpm.service
systemctl is-active php8.2-fpm.service
```

#### D盾查杀

d盾很好用，你可以不断的把源码拉下来拖进d盾扫描来查杀shell

#### 通防

如果比赛允许你上通防来检测自己的服务器话可以上。
