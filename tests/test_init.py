import base64
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('init', Path(__file__).resolve().parents[1] / 'scripts/vps_init.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class InitTests(unittest.TestCase):
    def test_ports_reject_injection_and_bounds(self):
        for value in ('0', '65536', '22; reboot', '-1', '22\nflush ruleset'):
            with self.assertRaises(Exception):
                m.ports(value)
        self.assertEqual(m.ports('443,80,443'), [80, 443])

    def test_public_key_validates_wire_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp).resolve() / 'key'
            blob = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + bytes(range(32))
            p.write_text('ssh-ed25519 ' + base64.b64encode(blob).decode() + ' comment\n')
            key, fp = m.public_key(p)
            self.assertTrue(fp.startswith('SHA256:'))
            self.assertNotIn('comment', key)
            for invalid in ('ssh-ed25519 AAAA', '-----BEGIN OPENSSH PRIVATE KEY-----', key + '\n' + key, 'command="id" ' + key):
                p.write_text(invalid)
                with self.assertRaises(Exception):
                    m.public_key(p)

    def test_firewall_owns_one_table_and_preserves_forwarding(self):
        rules = m.firewall([5522, 22, 443], [], True)
        self.assertIn('tcp dport { 22, 443, 5522 }', rules)
        self.assertIn('ipv6-icmp accept', rules)
        self.assertIn('udp sport 67 udp dport 68', rules)
        self.assertIn('tailscale0', rules)
        self.assertNotIn('flush ruleset', rules)
        self.assertNotIn('chain forward', rules)
        self.assertNotIn('chain output', rules)
        self.assertNotIn('tcp dport { 22,', m.firewall([5522], [], False))

    def test_ssh_preserves_match_and_nonport_settings(self):
        text = 'Port 22\n  pOrT 2222\n# Port 80\nMatch User backup\n ForceCommand internal-sftp\n'
        result = m.without_ports(text)
        self.assertIn('Match User backup\n ForceCommand internal-sftp', result)
        self.assertEqual(result.count('# tcpfit managed port:'), 2)
        self.assertTrue(m.ssh_config([5522, 22]).startswith('Port 22\nPort 5522\n'))

    def test_fresh_key_connection_proof(self):
        tx = {'port': 5522, 'ready': 100, 'fingerprint': 'SHA256:TEST'}
        c = '2001:db8::1 1234 2001:db8::2 5522'
        r = {'_PID': '42', '__REALTIME_TIMESTAMP': '101000000',
             'MESSAGE': 'Accepted publickey for root from 2001:db8::1 port 1234 ssh2: ED25519 SHA256:TEST'}
        self.assertTrue(m.authenticated(tx, c, {42}, [r]))
        for change in ({'_PID': '43'}, {'__REALTIME_TIMESTAMP': '99000000'},
                       {'MESSAGE': r['MESSAGE'].replace('TEST', 'OTHER')},
                       {'MESSAGE': r['MESSAGE'].replace('publickey', 'password')}):
            self.assertFalse(m.authenticated(tx, c, {42}, [dict(r, **change)]))
        self.assertFalse(m.authenticated(tx, c[:-4] + '22', {42}, [r]))
        self.assertFalse(m.authenticated(tx, None, {42}, [r]))

    def test_symlink_write_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp).resolve() / 'real'
            real.write_text('keep')
            link = Path(tmp).resolve() / 'link'
            link.symlink_to(real)
            with self.assertRaises(ValueError):
                m.atomic(link, 'changed')
            self.assertEqual(real.read_text(), 'keep')

    def test_existing_firewall_jump_to_reject_is_blocked(self):
        rules = [{'chain': {'family': 'inet', 'table': 'other', 'name': 'input', 'hook': 'input'}},
                 {'rule': {'family': 'inet', 'table': 'other', 'chain': 'input', 'expr': [{'jump': {'target': 'deny'}}]}},
                 {'rule': {'family': 'inet', 'table': 'other', 'chain': 'deny', 'expr': [{'reject': None}]}}]
        with self.assertRaises(ValueError):
            m.check_existing_rules(rules, False)

    def test_rollback_restores_files_and_own_table_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            config = root / 'config'
            config.write_text('before\n')
            added = root / 'added'
            tx = {'status': 'pending', 'backup': str(Path(tmp).resolve()), 'files': {}, 'table': None, 'services': {}}
            calls = []
            def fake_run(*args, **kwargs):
                calls.append(args)
                return subprocess.CompletedProcess(args, 0, '', '')
            with patch.object(m, 'STATE', root), patch.object(m, 'FW_UNIT', root / 'unit'), patch.object(m, 'run', fake_run):
                m.backup(tx, [config, added])
                config.write_text('after\n')
                added.write_text('new\n')
                m.rollback(tx)
                self.assertEqual(config.read_text(), 'before\n')
                self.assertFalse(added.exists())
                self.assertEqual(tx['status'], 'rolled-back')
                self.assertIn(('nft', 'delete', 'table', 'inet', m.TABLE), calls)
                self.assertFalse(any('ruleset' in call for call in calls))

    def test_timer_cannot_rollback_confirmed_transaction(self):
        with patch.object(m, 'run') as run:
            m.rollback({'status': 'confirmed'}, automatic=True)
            run.assert_not_called()

    def test_rollback_failure_is_not_reported_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            tx = {'status': 'pending', 'files': {}, 'table': None, 'services': {}}
            def fail(*args, **kwargs):
                if args[:2] == ('/usr/sbin/sshd', '-t'):
                    raise RuntimeError('invalid config')
                return subprocess.CompletedProcess(args, 0, '', '')
            with patch.object(m, 'STATE', Path(tmp).resolve()), patch.object(m, 'FW_UNIT', Path(tmp).resolve() / 'absent'), patch.object(m, 'run', fail), patch.object(m, 'disarm') as disarm:
                with self.assertRaises(RuntimeError):
                    m.rollback(tx)
                self.assertEqual(tx['status'], 'pending')
                disarm.assert_not_called()

    def test_prepare_failure_restores_before_rethrow(self):
        args = m.parser().parse_args(['prepare', '--key-file', '/unused'])
        args.plan = False
        args.network = []
        args.key = 'ssh-ed25519 test'
        args.fingerprint = 'SHA256:test'
        args.old_ports = [22]
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(m, 'STATE', Path(tmp).resolve()), patch.object(m, 'preflight'), patch.object(m, 'ssh_files', return_value=[]), patch.object(m.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, '', '')), patch.object(m, 'backup'), patch.object(m, 'arm', side_effect=RuntimeError('timer failed')), patch.object(m, 'rollback') as rollback:
                with self.assertRaisesRegex(RuntimeError, 'timer failed'):
                    m.prepare(args)
                rollback.assert_called_once()

    def test_timer_uses_activation_delay_even_on_old_boot(self):
        files = {}
        def capture(path, text, mode=0o644):
            files[Path(path).name] = text
        with patch.object(m, 'SOURCE', 'source', create=True), patch.object(m, 'atomic', capture), patch.object(m, 'run'), patch.object(m, 'service_state', return_value={'active': True}):
            m.arm({}, 600)
        timer = files[m.TIMER + '.timer']
        self.assertIn('OnActiveSec=600s', timer)
        self.assertNotIn('OnBootSec', timer)

    def test_confirm_rejects_old_session_without_mutating(self):
        tx = {'status': 'pending', 'ready': 100, 'port': 5522}
        with patch.object(m, 'load', return_value=tx), patch.object(m, 'run', return_value=subprocess.CompletedProcess([], 0, '', '')), patch.object(m, 'ancestors', return_value=set()), patch.object(m, 'apply_files') as apply:
            with self.assertRaises(ValueError):
                m.confirm()
            apply.assert_not_called()

    def test_confirmation_failure_rolls_back(self):
        tx = {'status': 'pending', 'ready': 100, 'port': 5522}
        with patch.object(m, 'load', return_value=tx), patch.object(m, 'run', return_value=subprocess.CompletedProcess([], 0, '', '')), patch.object(m, 'ancestors', return_value={42}), patch.object(m, 'authenticated', return_value=True), patch.object(m, 'apply_files', side_effect=RuntimeError('nft rejected')), patch.object(m, 'save'), patch.object(m, 'rollback') as rollback:
            with self.assertRaisesRegex(RuntimeError, 'nft rejected'):
                m.confirm()
            rollback.assert_called_once_with(tx)
            self.assertEqual(tx['status'], 'pending')


if __name__ == '__main__':
    unittest.main()
