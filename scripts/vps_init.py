#!/usr/bin/env python3
"""Transactional host initialization. Embedded in tcpfit.sh by bundle_init.py."""
import argparse
import base64
import fcntl
import glob
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

STATE = Path('/var/lib/tcpfit/init')
SSH = Path('/etc/ssh/sshd_config')
SSH_DROP = Path('/etc/ssh/tcpfit-init.conf')
NFT = Path('/etc/tcpfit/firewall.nft')
FW_UNIT = Path('/etc/systemd/system/tcpfit-firewall.service')
JAIL = Path('/etc/fail2ban/jail.d/zz-tcpfit.local')
CLOUD = Path('/etc/cloud/cloud.cfg.d/99-tcpfit-ssh.cfg')
TIMER = 'tcpfit-init-rollback'
TABLE = 'tcpfit_host'


def run(*args, check=True, input=None):
    p = subprocess.run([str(x) for x in args], input=input, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and p.returncode:
        raise RuntimeError(f'{shlex.join(map(str, args))}: {p.stderr.strip() or p.stdout.strip()}')
    return p


def safe_path(path):
    path = Path(path)
    if any(p.is_symlink() for p in [path, *path.parents]):
        raise ValueError(f'拒绝覆盖符号链接: {path}')
    return path


def atomic(path, text, mode=0o644):
    path = safe_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as out:
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def ports(value):
    try:
        values = sorted(set(int(x) for x in value.split(',') if x))
    except ValueError:
        raise argparse.ArgumentTypeError('端口须为逗号分隔的整数')
    if any(x < 1 or x > 65535 for x in values):
        raise argparse.ArgumentTypeError('端口范围为 1..65535')
    return values


def port(value):
    values = ports(value)
    if len(values) != 1:
        raise argparse.ArgumentTypeError('需要一个端口')
    return values[0]


def public_key(path):
    lines = Path(path).read_text().strip().splitlines()
    if len(lines) != 1:
        raise ValueError('需要单行 ED25519 公钥文件，不能包含私钥或 authorized_keys 选项')
    fields = lines[0].split()
    if len(fields) < 2 or fields[0] != 'ssh-ed25519':
        raise ValueError('仅接受 ssh-ed25519 公钥')
    blob = base64.b64decode(fields[1], validate=True)
    prefix = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'
    if len(blob) != len(prefix) + 32 or not blob.startswith(prefix):
        raise ValueError('ED25519 公钥编码无效')
    fp = 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
    return ' '.join(fields[:2]), fp


def ssh_files(path=SSH, seen=None):
    """Resolve Include files, retaining all other sshd settings and Match blocks."""
    seen = set() if seen is None else seen
    path = safe_path(path)
    if path in seen:
        return []
    if len(seen) >= 64:
        raise ValueError('SSH Include 文件过多')
    seen.add(path)
    result = [path]
    for line in path.read_text().splitlines():
        fields = shlex.split(line, comments=True)
        if fields and fields[0].lower() == 'include':
            for pattern in fields[1:]:
                pattern = str(Path('/etc/ssh') / pattern)
                for name in sorted(glob.glob(pattern)):
                    if Path(name) != SSH_DROP:
                        result.extend(ssh_files(Path(name), seen))
    return result


def without_ports(text):
    # Port is global-only in OpenSSH; Match-local settings otherwise stay intact.
    return ''.join('# tcpfit managed port: ' + line if re.match(r'^\s*Port\s+', line, re.I)
                   else line for line in text.splitlines(keepends=True))


def ssh_config(listen):
    return ''.join(f'Port {p}\n' for p in sorted(set(listen))) + '''PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PermitRootLogin prohibit-password
AuthenticationMethods publickey
MaxAuthTries 3
LoginGraceTime 30
MaxStartups 10:30:60
'''


def firewall(tcp, udp, tailscale):
    udp = sorted(set(udp) | ({41641} if tailscale else set()))
    rules = [f'add table inet {TABLE}', f'flush table inet {TABLE}',
             f'table inet {TABLE} {{', ' chain input {',
             '  type filter hook input priority 10; policy drop;',
             '  iifname "lo" accept', '  ct state invalid drop',
             '  ct state established,related accept',
             '  meta l4proto ipv6-icmp accept', '  ip protocol icmp accept',
             '  udp sport 67 udp dport 68 accept',
             '  udp sport 547 udp dport 546 accept']
    if tailscale:
        rules.append('  iifname "tailscale0" accept')
    if tcp:
        rules.append('  tcp dport { ' + ', '.join(map(str, sorted(set(tcp)))) + ' } ct state new accept')
    if udp:
        rules.append('  udp dport { ' + ', '.join(map(str, udp)) + ' } accept')
    rules.extend(['  counter drop', ' }', '}'])
    # No output/forward chain: container/VPN forwarding remains owned by its manager.
    return '\n'.join(rules) + '\n'


def jail(listen):
    return '''[sshd]
enabled = true
backend = systemd
mode = aggressive
banaction = nftables-multiport
banaction_allports = nftables-allports
ignoreip = 127.0.0.1/8 ::1
ignoreself = true
usedns = no
findtime = 10m
maxretry = 5
bantime = 1h
bantime.increment = true
bantime.factor = 2
bantime.maxtime = 7d
port = ''' + ','.join(map(str, sorted(set(listen)))) + '\n'


def save(tx):
    text = json.dumps(tx, indent=2) + '\n'
    atomic(STATE / 'transaction.json', text, 0o600)
    if tx.get('backup'):
        atomic(Path(tx['backup']) / 'transaction.json', text, 0o600)


def load():
    return json.loads((STATE / 'transaction.json').read_text())


def backup(tx, paths):
    for path in paths:
        path = safe_path(path)
        name = str(path)
        if name in tx['files']:
            continue
        record = {'exists': path.exists()}
        if path.exists():
            st = path.stat()
            dest = Path(tx['backup']) / ('file-' + str(len(tx['files'])))
            shutil.copyfile(path, dest)
            os.chmod(dest, 0o600)
            record.update(copy=str(dest), mode=st.st_mode & 0o7777, uid=st.st_uid, gid=st.st_gid)
        tx['files'][name] = record
    save(tx)


def effective(connection=None):
    args = ['/usr/sbin/sshd', '-T']
    if connection:
        src, _, dst, dst_port = connection.split()
        ipaddress.ip_address(src)
        ipaddress.ip_address(dst)
        args += ['-C', f'user=root,host={src},addr={src},laddr={dst},lport={int(dst_port)}']
    result = {}
    for line in run(*args).stdout.splitlines():
        key, _, value = line.partition(' ')
        result.setdefault(key, []).append(value)
    return result


def validate_ssh(tx, listen, connection=None):
    run('/usr/sbin/sshd', '-t')
    cfg = effective(connection)
    expected = {'passwordauthentication': 'no', 'kbdinteractiveauthentication': 'no',
                'pubkeyauthentication': 'yes', 'authenticationmethods': 'publickey',
                'permitrootlogin': 'without-password'}
    for key, value in expected.items():
        if cfg.get(key) != [value]:
            raise RuntimeError(f'SSH 配置被覆盖: {key}={cfg.get(key)}')
    if set(map(int, cfg.get('port', []))) != set(listen):
        raise RuntimeError('SSH Port 与计划不符，检查 Include / systemd 启动参数')


def service_state(name):
    return {key: run('systemctl', 'is-' + key, name, check=False).returncode == 0
            for key in ('enabled', 'active')}


def check_existing_rules(rules, tailscale):
    reachable = {(x['chain']['family'], x['chain']['table'], x['chain']['name'])
                 for x in rules if 'chain' in x and x['chain'].get('hook') == 'input'
                 and x['chain']['table'] != TABLE}
    pending = True
    while pending:
        pending = False
        for item in rules:
            r = item.get('rule', {})
            key = (r.get('family'), r.get('table'), r.get('chain'))
            if key not in reachable or r.get('table') == 'f2b-table':
                continue
            if tailscale and r.get('chain', '').startswith('ts-'):
                continue
            for expr in r.get('expr', []):
                if 'drop' in expr or 'reject' in expr:
                    raise ValueError(f"已有拒绝入站规则 {key}，需先迁移允许端口")
                for action in ('jump', 'goto'):
                    if action in expr:
                        target = (*key[:2], expr[action]['target'])
                        if target not in reachable:
                            reachable.add(target)
                            pending = True


def preflight(args):
    if os.geteuid() != 0 or not Path('/run/systemd/system').is_dir():
        raise ValueError('仅支持使用 systemd 的 Debian/Ubuntu，须以 root 运行')
    release = dict(line.split('=', 1) for line in Path('/etc/os-release').read_text().splitlines() if '=' in line)
    if release.get('ID', '').strip('"') not in ('debian', 'ubuntu'):
        raise ValueError('初始化暂只支持 Debian/Ubuntu')
    if os.environ.get('SUDO_USER', 'root') != 'root':
        raise ValueError('当前版本仅初始化 root；请直接以 root SSH 登录')
    for name in ('ssh.socket', 'sshd.socket', 'ufw.service', 'firewalld.service'):
        st = service_state(name)
        if st['active'] or st['enabled']:
            raise ValueError(f'{name} 已启用；先单独处理现有防火墙/SSH socket 配置')
    run('/usr/sbin/sshd', '-t')
    if not service_state('ssh.service')['active']:
        raise ValueError('需要处于运行状态的 ssh.service')
    cfg = effective(os.environ.get('SSH_CONNECTION'))
    if cfg.get('authorizedkeyscommand', ['none']) != ['none'] or cfg.get('authorizedkeysfile') != ['.ssh/authorized_keys .ssh/authorized_keys2']:
        # A single default authorized_keys is also common.
        if cfg.get('authorizedkeyscommand', ['none']) != ['none'] or cfg.get('authorizedkeysfile') != ['.ssh/authorized_keys']:
            raise ValueError('自定义 AuthorizedKeysFile/Command，需先人工适配')
    import pwd
    if pwd.getpwnam('root').pw_dir != '/root':
        raise ValueError('当前版本要求 root home 为 /root')
    args.key, args.fingerprint = public_key(args.key_file)
    args.old_ports = sorted(set(map(int, cfg['port'])))
    if args.ssh_port in args.allow_tcp:
        args.allow_tcp.remove(args.ssh_port)
    if set(args.old_ports) & set(args.allow_tcp):
        raise ValueError('--allow-tcp 不应包含旧 SSH 端口，否则迁移后仍会放行')
    # Binding -p/-f/-o in systemd bypasses config-file changes.
    start = run('systemctl', 'show', 'ssh.service', '-p', 'ExecStart', '--value').stdout
    if re.search(r'\s-[pfo](?:\s|\S)', start):
        raise ValueError('ssh.service 使用自定义 -p/-f/-o 参数')
    env = Path('/etc/default/ssh')
    if env.exists():
        for line in env.read_text().splitlines():
            if re.match(r'^\s*SSHD_OPTS=', line) and shlex.split(line.split('=', 1)[1], comments=True) not in ([], ['']):
                raise ValueError('/etc/default/ssh 的 SSHD_OPTS 非空')
    if shutil.which('nft'):
        rules = json.loads(run('nft', '-j', 'list', 'ruleset').stdout)['nftables']
        # Existing restrictive base chains can veto our accepts. Do not rewrite them.
        for item in rules:
            ch = item.get('chain', {})
            if ch.get('hook') == 'input' and ch.get('policy') == 'drop' and ch.get('table') != TABLE:
                raise ValueError(f"已有 input/drop 防火墙 {ch.get('table')}，需先迁移允许端口")
        check_existing_rules(rules, args.tailscale)
    return cfg


def arm(tx, seconds):
    # Persistent units: a reboot while pending must also restore access.
    atomic(STATE / 'rollback.py', SOURCE, 0o700)
    unit = f'''[Unit]
Description=Rollback unconfirmed tcpfit initialization
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 {STATE}/rollback.py rollback --automatic
'''
    atomic(Path('/etc/systemd/system') / (TIMER + '.service'), unit)
    atomic(Path('/etc/systemd/system') / (TIMER + '.timer'), f'''[Unit]
Description=Rollback unconfirmed tcpfit initialization
[Timer]
OnActiveSec={seconds}s
AccuracySec=1s
Unit={TIMER}.service
[Install]
WantedBy=timers.target
''')
    run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', '--now', TIMER + '.timer')
    if not service_state(TIMER + '.timer')['active']:
        raise RuntimeError('自动回滚计时器没有启动')


def disarm():
    run('systemctl', 'disable', '--now', TIMER + '.timer')


def apply_files(tx, listen):
    atomic(SSH_DROP, ssh_config(listen))
    atomic(NFT, firewall(listen + tx['allow_tcp'], tx['allow_udp'], tx['tailscale']))
    atomic(JAIL, jail(listen))
    validate_ssh(tx, listen, os.environ.get('SSH_CONNECTION'))
    run('nft', '-c', '-f', NFT)
    run('fail2ban-client', '-t')
    run('systemctl', 'enable', '--now', 'tcpfit-firewall.service')
    run('systemctl', 'reload', 'tcpfit-firewall.service')
    run('systemctl', 'reload', 'ssh.service')
    run('systemctl', 'enable', '--now', 'fail2ban.service')
    run('fail2ban-client', 'reload', '--restart', 'sshd')
    run('fail2ban-client', 'status', 'sshd')


def prepare(args):
    if (STATE / 'transaction.json').exists() and load()['status'] in ('preparing', 'pending'):
        raise ValueError('有未确认的初始化；先 confirm 或 rollback')
    preflight(args)
    files = ssh_files()
    if args.plan:
        print(json.dumps({'ssh_port': args.ssh_port, 'old_ports': args.old_ports,
                          'fingerprint': args.fingerprint, 'tcp': args.allow_tcp, 'udp': args.allow_udp,
                          'tailscale': args.tailscale, 'network': args.network,
                          'ssh_files': list(map(str, files)), 'rollback_seconds': args.rollback_seconds}, indent=2))
        return
    # Package installation precedes the transaction: it must not consume the rollback window.
    env = os.environ.copy()
    env['DEBIAN_FRONTEND'] = 'noninteractive'
    subprocess.run(['apt-get', 'update', '-qq'], env=env, check=True)
    subprocess.run(['apt-get', 'install', '-y', 'nftables', 'fail2ban', 'python3-systemd'], env=env, check=True)
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(STATE, 0o700)
    dest = Path(tempfile.mkdtemp(prefix=time.strftime('%Y%m%d-%H%M%S-'), dir=STATE))
    tx = dict(status='preparing', created=time.time(), backup=str(dest), files={},
              port=args.ssh_port, old_ports=args.old_ports, fingerprint=args.fingerprint,
              allow_tcp=args.allow_tcp, allow_udp=args.allow_udp, tailscale=args.tailscale,
              network=args.network, services={n: service_state(n) for n in ('tcpfit-firewall.service', 'fail2ban.service')})
    old_table = run('nft', 'list', 'table', 'inet', TABLE, check=False)
    tx['table'] = old_table.stdout if old_table.returncode == 0 else None
    auth = Path('/root/.ssh/authorized_keys')
    retention = Path('/etc/fail2ban/fail2ban.d/zz-tcpfit.local')
    backup(tx, [*files, SSH_DROP, NFT, FW_UNIT, JAIL, CLOUD, retention, auth])
    try:
        arm(tx, args.rollback_seconds)
        for path in files:
            text = without_ports(path.read_text())
            if path == SSH:
                text = '\n'.join(line for line in text.split('\n') if line.strip() != f'Include {SSH_DROP}')
                text = f'Include {SSH_DROP}\n' + text
            atomic(path, text, path.stat().st_mode & 0o777)
        safe_path(auth.parent).mkdir(mode=0o700, exist_ok=True)
        existing = auth.read_text() if auth.exists() else ''
        if not any(line.split()[:2] == args.key.split() for line in existing.splitlines()):
            existing = existing.rstrip('\n') + ('\n' if existing else '') + args.key + ' tcpfit-init\n'
        atomic(auth, existing, 0o600)
        atomic(CLOUD, 'ssh_pwauth: false\n')
        atomic(retention, '[Definition]\nallowipv6 = auto\ndbpurgeage = 691200\n')
        atomic(FW_UNIT, f'''[Unit]
Description=tcpfit host firewall (owned table only)
After=network-pre.target
Before=network.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f {NFT}
ExecReload=/usr/sbin/nft -f {NFT}
ExecStop=/usr/sbin/nft delete table inet {TABLE}
[Install]
WantedBy=multi-user.target
''')
        run('systemctl', 'daemon-reload')
        apply_files(tx, sorted(set(args.old_ports + [args.ssh_port])))
        tx['status'] = 'pending'
        tx['ready'] = time.time()
        save(tx)
    except BaseException:
        rollback(tx)
        raise
    print(f"准备完成；{args.rollback_seconds} 秒内从新建的 root 密钥 SSH 连接执行 tcpfit init confirm。")
    print(f"目标端口 {args.ssh_port}，指定公钥 {args.fingerprint}；备份 {dest}")
    print('Termark 必须新建连接，连接池复用的旧会话不会通过验收。')


def ancestors():
    ids, pid = set(), os.getpid()
    while pid > 1 and pid not in ids:
        ids.add(pid)
        text = Path(f'/proc/{pid}/status').read_text()
        pid = int(re.search(r'^PPid:\s*(\d+)', text, re.M).group(1))
    return ids


def authenticated(tx, connection, ids, records):
    if not connection or len(connection.split()) != 4:
        return False
    src, src_port, _, dst_port = connection.split()
    if dst_port != str(tx['port']):
        return False
    needle = f'Accepted publickey for root from {src} port {src_port} '
    for entry in records:
        try:
            recent = int(entry.get('__REALTIME_TIMESTAMP', 0)) / 1e6 >= tx['ready']
            message = entry.get('MESSAGE', '')
            if recent and int(entry.get('_PID', 0)) in ids and message.startswith(needle) and message.split()[-1] == tx['fingerprint']:
                return True
        except (ValueError, TypeError):
            continue
    return False


def confirm():
    tx = load()
    if tx['status'] != 'pending':
        raise ValueError('没有待确认的初始化')
    connection = os.environ.get('SSH_CONNECTION', '')
    journal = run('journalctl', '_COMM=sshd', '+', '_COMM=sshd-session', '--since', '@' + str(int(tx['ready'])), '-o', 'json', '--no-pager').stdout
    records = [json.loads(line) for line in journal.splitlines() if line]
    if not authenticated(tx, connection, ancestors(), records):
        raise ValueError('需从准备完成之后新建的 root SSH 连接确认，且端口/登录公钥必须匹配；旧连接不能确认')
    try:
        apply_files(tx, [tx['port']])
        validate_ssh(tx, [tx['port']], connection)
        tx['status'] = 'confirmed'
        save(tx)  # Timer racing with confirm sees a committed transaction under the same lock.
        disarm()
    except BaseException:
        tx['status'] = 'pending'
        save(tx)
        rollback(tx)
        raise
    print(f"安全初始化已确认：SSH {tx['port']} / 密钥认证 / Fail2ban / nftables。备份 {tx['backup']}")
    if tx['network']:
        cmd = ['/usr/local/bin/tcpfit', 'tune', *tx['network']]
        print('执行网络调优: ' + shlex.join(cmd), flush=True)
        env = os.environ.copy()
        env['TCPFIT_NO_TELEMETRY'] = '1'
        result = subprocess.run(cmd, env=env)
        tx['network_exit'] = result.returncode
        save(tx)
        if result.returncode:
            raise RuntimeError('安全初始化已生效；网络调优失败，请检查 tcpfit status 后重跑 tune')


def rollback(tx=None, automatic=False):
    tx = load() if tx is None else tx
    if tx['status'] == 'rolled-back' or (automatic and tx['status'] not in ('pending', 'preparing')):
        return
    errors = []
    def attempt(fn):
        try:
            fn()
        except Exception as e:
            errors.append(str(e))
    # Stop only our firewall; never flush the whole ruleset.
    if FW_UNIT.exists():
        attempt(lambda: run('systemctl', 'stop', 'tcpfit-firewall.service'))
    for name, record in tx['files'].items():
        def restore(name=name, record=record):
            path = safe_path(name)
            if record['exists']:
                atomic(path, Path(record['copy']).read_text(), record['mode'])
                os.chown(path, record['uid'], record['gid'])
            elif path.exists():
                path.unlink()
        attempt(restore)
    attempt(lambda: run('systemctl', 'daemon-reload'))
    attempt(lambda: run('/usr/sbin/sshd', '-t'))
    attempt(lambda: run('systemctl', 'reload', 'ssh.service'))
    if tx['table']:
        attempt(lambda: run('nft', '-f', '-', input=f'add table inet {TABLE}\nflush table inet {TABLE}\n' + tx['table']))
    elif run('nft', 'list', 'table', 'inet', TABLE, check=False).returncode == 0:
        attempt(lambda: run('nft', 'delete', 'table', 'inet', TABLE))
    for name, state in tx['services'].items():
        if name == 'tcpfit-firewall.service' and not FW_UNIT.exists():
            # New unit was removed; remove the enable symlink left by systemctl.
            link = Path('/etc/systemd/system/multi-user.target.wants/tcpfit-firewall.service')
            if link.is_symlink():
                link.unlink()
            continue
        attempt(lambda name=name, state=state: run('systemctl', 'enable' if state['enabled'] else 'disable', name))
        attempt(lambda name=name, state=state: run('systemctl', 'restart' if state['active'] else 'stop', name))
    if errors:
        tx['rollback_errors'] = errors
        save(tx)
        raise RuntimeError('回滚未完全成功: ' + '; '.join(errors))
    tx['status'] = 'rolled-back'
    save(tx)
    disarm()
    print('安全配置已回滚。新增软件包保留；TCP 参数独立使用 tcpfit rollback 恢复。')


def parser():
    p = argparse.ArgumentParser(description='新 VPS 安全 + 网络初始化；prepare 后必须新建密钥连接 confirm')
    sub = p.add_subparsers(dest='action', required=True)
    for name in ('prepare', 'plan'):
        q = sub.add_parser(name)
        q.add_argument('--key-file', required=True, help='ED25519 公钥文件，绝不传私钥')
        q.add_argument('--ssh-port', type=port, default=5522)
        q.add_argument('--allow-tcp', type=ports, default=[])
        q.add_argument('--allow-udp', type=ports, default=[])
        q.add_argument('--tailscale', action='store_true', help='放行 tailscale0 和 UDP 41641')
        q.add_argument('--rollback-seconds', type=int, default=600)
        q.add_argument('--bw', type=int, help='实测或套餐带宽 Mbps；省略则只做安全初始化')
        q.add_argument('--rtt', type=int, default=150, help='目标业务 RTT 毫秒，不是近处测速点 RTT')
        q.add_argument('--role', choices=('proxy', 'bulk', 'mixed'), default='proxy')
        q.add_argument('--no-initcwnd', action='store_true')
    sub.add_parser('confirm')
    sub.add_parser('status')
    q = sub.add_parser('rollback')
    q.add_argument('--automatic', action='store_true', help=argparse.SUPPRESS)
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    if args.action in ('prepare', 'plan'):
        if not 120 <= args.rollback_seconds <= 3600:
            raise ValueError('回滚窗口必须为 120..3600 秒')
        if not 1 <= args.rtt <= 2000 or (args.bw is not None and not 1 <= args.bw <= 100000):
            raise ValueError('RTT 范围 1..2000 ms，带宽范围 1..100000 Mbps')
        args.plan = args.action == 'plan'
        args.network = ['--role', args.role, '--bw', str(args.bw), '--rtt', str(args.rtt)] if args.bw else []
        if args.no_initcwnd and args.network:
            args.network.append('--no-initcwnd')
    if os.geteuid() != 0:
        raise ValueError('需要 root')
    with open('/var/lock/tcpfit-init.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.action in ('prepare', 'plan'):
            prepare(args)
        elif args.action == 'confirm':
            confirm()
        elif args.action == 'rollback':
            rollback(automatic=args.automatic)
        else:
            print(json.dumps(load(), indent=2))


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print(f'tcpfit init: {exc}', file=sys.stderr)
        sys.exit(1)
