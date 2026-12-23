import struct, socket

def eth(t, payload):
    return b'\x00' * 6 + b'\x11' * 6 + struct.pack('>H', t) + payload

def ip(proto, src, dst, l4):
    h = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(l4), 0, 0, 64, proto, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    return h + l4

def tcp(sp, dp, flags):
    return struct.pack('>HHIIBBHHH', sp, dp, 0, 0, 0x50, flags, 1000, 0, 0)

def udp(sp, dp):
    return struct.pack('>HHHH', sp, dp, 8, 0)

packets = []
for i in range(5):
    packets.append(eth(0x0800, ip(6, '192.168.1.5', '10.0.0.1', tcp(40000 + i, 443, 0x02))))
for i in range(3):
    packets.append(eth(0x0800, ip(6, '10.0.0.1', '192.168.1.5', tcp(443, 40000, 0x12))))
for i in range(4):
    packets.append(eth(0x0800, ip(17, '192.168.1.5', '8.8.8.8', udp(5000, 53))))
packets.append(eth(0x0800, ip(1, '192.168.1.5', '8.8.8.8', b'\x08\x00' + b'\x00' * 6)))
packets.append(eth(0x0806, b'\x00' * 28))
packets.append(eth(0x86DD, b'\x00' * 40))

with open('test_le.pcap', 'wb') as f:
    f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for p in packets:
        f.write(struct.pack('<IIII', 0, 0, len(p), len(p)) + p)
print('test_le.pcap created with', len(packets), 'packets')