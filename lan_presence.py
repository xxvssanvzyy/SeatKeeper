"""Small, directed probes on the phone's actual IPv4 link."""
import ctypes
import errno
import ipaddress
import secrets
import selectors
import socket
import struct
import time
from contextlib import ExitStack


ERROR_BAD_NET_NAME = 67
ERROR_HOST_UNREACHABLE = 1232
ERROR_TIMEOUT = 1460


class NeighborRow(ctypes.Structure):
    # MIB_IPNET_ROW2, with the 28-byte SOCKADDR_INET union aligned as ULONG.
    _fields_ = [('address', ctypes.c_uint32 * 7), ('index', ctypes.c_uint32),
                ('luid', ctypes.c_uint64), ('physical', ctypes.c_ubyte * 32),
                ('length', ctypes.c_uint32), ('state', ctypes.c_int32),
                ('flags', ctypes.c_ubyte), ('reachability_time', ctypes.c_uint32)]


def _sockaddr_ipv4(ip):
    address = (ctypes.c_uint32 * 7)()
    packed = struct.pack('<HH4s', socket.AF_INET, 0, socket.inet_aton(ip))
    ctypes.memmove(ctypes.addressof(address), packed, len(packed))
    return address


def _neighbor_row(ip, interface_index):
    row = NeighborRow()
    row.index = interface_index
    row.address = _sockaddr_ipv4(ip)
    return row


def fresh_neighbor_mac(ip, interface_index, source=None):
    """Return a fresh MAC, an empty string on no reply, or None on an API error."""
    if not interface_index:
        return None
    row = _neighbor_row(ip, interface_index)
    source_address = _sockaddr_ipv4(source) if source else None
    status = ctypes.windll.iphlpapi.ResolveIpNetEntry2(ctypes.byref(row), source_address)
    if status in (ERROR_BAD_NET_NAME, ERROR_HOST_UNREACHABLE, ERROR_TIMEOUT):
        return ''
    if status or row.length != 6:
        return None
    return bytes(row.physical[:6]).hex('-')


def reachable_neighbor(ip, interface_index, mac):
    """Only Windows' reachable state counts; stale, static and probing rows do not."""
    if not mac or not interface_index:
        return False
    row = _neighbor_row(ip, interface_index)
    query = ctypes.windll.iphlpapi.GetIpNetEntry2
    if query(ctypes.byref(row)) != 0 or row.state != 5 or row.flags & 2 or row.length != 6:
        return False
    return bytes(row.physical[:6]).hex('-') == mac


def route_for(ip, interfaces):
    try:
        address = ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    candidates = []
    for row in interfaces:
        network = ipaddress.IPv4Network(row['network'])
        if (address in network and str(address) != row['ip']
                and (network.prefixlen >= 31 or address not in (network.network_address, network.broadcast_address))):
            candidates.append((network.prefixlen, row))
    if not candidates:
        return None
    prefix = max(length for length, _ in candidates)
    best = [row for length, row in candidates if length == prefix]
    if len({row.get('index') for row in best}) == 1:
        return best[0]
    index = ctypes.c_uint32()
    destination = struct.unpack('<I', address.packed)[0]
    if ctypes.windll.iphlpapi.GetBestInterface(destination, ctypes.byref(index)) != 0:
        return None
    return next((row for row in best if row.get('index') == index.value), None)


def search_hosts(network, target):
    # Bound broadcasts on large corporate networks. The neighbor-cache lookup
    # still considers the entire on-link prefix, even when it is larger than /22.
    block = ipaddress.IPv4Network(network)
    if block.prefixlen < 22:
        block = ipaddress.IPv4Network(target+'/22', strict=False)
    return (str(ip) for ip in block.hosts())


def directed_response(ip, source, timeout=0.9):
    """A TCP reply or a matching unicast DNS-SD answer is live host evidence."""
    nonce = secrets.token_bytes(2)
    query = nonce + struct.pack('!5H',0,1,0,0,0) + b'\x09_services\x07_dns-sd\x04_udp\x05local\x00' + struct.pack('!HH',12,1)
    with ExitStack() as sockets, selectors.DefaultSelector() as selector:
        for kind, port in ((socket.SOCK_STREAM,443),(socket.SOCK_DGRAM,5353)):
            try:
                sock = sockets.enter_context(socket.socket(socket.AF_INET,kind))
                sock.bind((source,0))
                sock.setblocking(False)
                if kind == socket.SOCK_STREAM:
                    status = sock.connect_ex((ip,port))
                    if status in (0,errno.ECONNREFUSED):
                        return 'TCP 应答'
                    if status in (errno.EINPROGRESS,errno.EWOULDBLOCK,errno.EALREADY):
                        selector.register(sock,selectors.EVENT_WRITE,'tcp')
                else:
                    sock.connect((ip,port))
                    sock.send(query)
                    selector.register(sock,selectors.EVENT_READ,'mdns')
            except OSError:
                continue
        deadline = time.monotonic()+timeout
        while selector.get_map() and time.monotonic()<deadline:
            for key,_ in selector.select(max(0,deadline-time.monotonic())):
                sock = key.fileobj
                try:
                    if key.data=='tcp':
                        if sock.getsockopt(socket.SOL_SOCKET,socket.SO_ERROR) in (0,errno.ECONNREFUSED):
                            return 'TCP 应答'
                    else:
                        reply = sock.recv(1500)
                        if len(reply)>=12 and reply[:2]==nonce and reply[2]&0x80:
                            return 'mDNS 应答'
                except OSError:
                    pass
                selector.unregister(sock)
    return ''
