"""Presence tests using substitutes for Windows and phone responses."""
import copy
import ctypes
import socket
import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent / 'payload'))
import lan_presence
import sentinel


PHONE = '192.0.2.9'
MAC = 'ba-01-02-03-04-05'
LAN = {'network': '192.0.2.0/24', 'index': 7, 'ip': '192.0.2.2', 'gateway': '192.0.2.1'}
OTHER_LAN = dict(LAN, index=8, ip='192.0.2.3')


@contextmanager
def substitute(module, **replacements):
    previous = {name: getattr(module, name) for name in replacements}
    try:
        for name, value in replacements.items():
            setattr(module, name, value)
        yield
    finally:
        for name, value in previous.items():
            setattr(module, name, value)


def cfg_for(mac=MAC):
    cfg = copy.deepcopy(sentinel.DEFAULTS)
    cfg['phone'].update(ip=PHONE, mac=mac)
    cfg['action'].update(pre_lock_delay=0, beep=False)
    return cfg


def test_route_and_active_arp():
    def best_interface(destination, index):
        assert destination == int.from_bytes(socket.inet_aton(PHONE), 'little')
        index._obj.value = LAN['index']
        return 0

    def resolve(row_ptr, source):
        row = row_ptr._obj
        assert row.index == LAN['index']
        assert bytes(source)[4:8] == socket.inet_aton(LAN['ip'])
        assert bytes(row.address)[4:8] == socket.inet_aton(PHONE)
        row.length = 6
        row.physical[:6] = bytes.fromhex(MAC.replace('-', ''))
        return 0

    api = ctypes.windll.iphlpapi
    with substitute(api, GetBestInterface=best_interface, ResolveIpNetEntry2=resolve):
        assert lan_presence.route_for(PHONE, [OTHER_LAN, LAN]) == LAN
        assert lan_presence.fresh_neighbor_mac(PHONE, LAN['index'], LAN['ip']) == MAC
    with substitute(api, ResolveIpNetEntry2=lambda *_: 67):
        assert lan_presence.fresh_neighbor_mac(PHONE, LAN['index'], LAN['ip']) == ''
    with substitute(api, ResolveIpNetEntry2=lambda *_: 5):
        assert lan_presence.fresh_neighbor_mac(PHONE, LAN['index'], LAN['ip']) is None


def test_phone_presence():
    def ping(ip, timeout, *, source):
        assert ip == PHONE and source == LAN['ip']
        return False

    with substitute(sentinel, ping_ok=ping, directed_response=lambda *_: 'TCP 应答',
                    reachable_neighbor=lambda *_: False, neighbor_table=lambda _: {PHONE: 'old-mac'},
                    fresh_neighbor_mac=lambda *_: MAC):
        assert sentinel.probe_phone(cfg_for(), link=LAN) == (True, '主动 ARP 应答')
    with substitute(sentinel, ping_ok=ping, directed_response=lambda *_: '',
                    reachable_neighbor=lambda *_: False, fresh_neighbor_mac=lambda *_: None):
        assert sentinel.probe_phone(cfg_for(), link=LAN)[0] is None
    with substitute(sentinel, ping_ok=ping, directed_response=lambda *_: '',
                    reachable_neighbor=lambda *_: False, fresh_neighbor_mac=lambda *_: ''):
        assert sentinel.probe_phone(cfg_for(), link=LAN)[0] is False
        assert sentinel.probe_phone(cfg_for(''), link=LAN)[0] is None


def test_gateway_uses_phone_interface():
    def ping(ip, timeout, *, source):
        assert ip == LAN['gateway'] and source == LAN['ip']
        return False

    def arp(ip, index, source):
        assert (ip, index, source) == (LAN['gateway'], LAN['index'], LAN['ip'])
        return MAC

    with substitute(sentinel, ping_ok=ping, fresh_neighbor_mac=arp):
        assert sentinel.network_state(LAN)[0]
        assert not sentinel.network_state(None)[0]


def test_unavailable_native_icmp_uses_source_bound_fallback():
    def unavailable(*_):
        raise OSError('native ICMP unavailable')

    def run(cmd, **_):
        assert cmd == ['ping', '-4', '-n', '1', '-w', '700', '-S', LAN['ip'], PHONE]
        return SimpleNamespace(returncode=0, stdout=b'Reply time<1ms TTL=64')

    with substitute(sentinel, icmp_echo=unavailable), substitute(sentinel.subprocess, run=run):
        assert sentinel.ping_ok(PHONE, source=LAN['ip'])


def test_lock_rechecks_route_and_phone():
    cfg = cfg_for()
    hub = sentinel.Hub(cfg)
    hub.stop = SimpleNamespace(is_set=lambda: False, wait=lambda _: False)
    expected = (sentinel.binding_context(cfg), 'Office', sentinel.phone_link_context(LAN))
    no_op = lambda *_args, **_kwargs: None
    attempts = []

    def lock(*_, **kwargs):
        assert kwargs['before_retry']()
        attempts.append(True)
        return True, 'locked'

    with substitute(sentinel, HUB=hub, local_ipv4_list=lambda: [LAN['ip'], OTHER_LAN['ip']],
                    check_ssid=lambda _: (True, 'Office'), network_state=lambda _: (True, ''),
                    recover_phone_ip=lambda *_, **__: False, log=no_op, set_status=no_op, do_lock=lock):
        with substitute(sentinel, phone_link=lambda *_: OTHER_LAN):
            assert sentinel.run_lock_sequence(cfg, 30, expected_context=expected) == 'aborted'
        with substitute(sentinel, phone_link=lambda *_: LAN):
            samples = iter([(False, 'miss'), (True, 'phone returned')])
            with substitute(sentinel, probe_phone=lambda *_, **__: next(samples)):
                assert sentinel.run_lock_sequence(cfg, 30, expected_context=expected) == 'aborted'
            assert not attempts
            with substitute(sentinel, probe_phone=lambda *_, **__: (False, 'miss')):
                assert sentinel.run_lock_sequence(cfg, 30, expected_context=expected) == 'ok'
            assert attempts == [True]


if __name__ == '__main__':
    test_route_and_active_arp()
    test_phone_presence()
    test_gateway_uses_phone_interface()
    test_unavailable_native_icmp_uses_source_bound_fallback()
    test_lock_rechecks_route_and_phone()
    print('5 Wi-Fi presence checks passed')
