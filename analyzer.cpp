// Packet Analyzer: reads a .pcap file and prints protocol statistics.
// Build: g++ -std=c++17 -Wall -Wextra -o analyzer analyzer.cpp
// Run:   ./analyzer capture.pcap

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <vector>

// ---- Helpers to read numbers from raw bytes ----
// Network protocols (Ethernet, IP, TCP) store numbers big-endian (high byte first).
static uint16_t be16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }

// The pcap file's own headers use the byte order of the machine that saved it.
struct Reader {
    bool swap = false;  // true if file byte order differs from ours
    uint32_t u32(const uint8_t* p) const {
        uint32_t v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
        if (swap) v = ((v & 0xFF) << 24) | ((v & 0xFF00) << 8) | ((v >> 8) & 0xFF00) | (v >> 24);
        return v;
    }
};

static std::string ip_to_string(const uint8_t* p) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
    return buf;
}

// Print the top N entries of a counting map, highest count first.
template <typename K>
static void print_top(const std::map<K, uint64_t>& m, size_t n) {
    std::vector<std::pair<K, uint64_t>> v(m.begin(), m.end());
    std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    for (size_t i = 0; i < v.size() && i < n; ++i)
        std::cout << "  " << v[i].first << "  (" << v[i].second << ")\n";
    if (v.empty()) std::cout << "  (none)\n";
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " capture.pcap\n";
        return 1;
    }
    std::ifstream f(argv[1], std::ios::binary);
    if (!f) { std::cerr << "Cannot open file: " << argv[1] << "\n"; return 1; }

    // ---- 1. Global pcap header: 24 bytes ----
    uint8_t gh[24];
    if (!f.read(reinterpret_cast<char*>(gh), 24)) {
        std::cerr << "File too small to be a pcap file\n";
        return 1;
    }
    Reader rd;
    uint32_t magic = (uint32_t)gh[0] | ((uint32_t)gh[1] << 8) | ((uint32_t)gh[2] << 16) | ((uint32_t)gh[3] << 24);
    if (magic == 0xA1B2C3D4 || magic == 0xA1B23C4D) rd.swap = false;
    else if (magic == 0xD4C3B2A1 || magic == 0x4D3CB2A1) rd.swap = true;
    else if (magic == 0x0A0D0D0A) {
        std::cerr << "This is a pcapng file. Please save/convert it as classic .pcap\n"
                  << "(Wireshark: File > Save As > 'Wireshark/tcpdump - pcap')\n";
        return 1;
    } else {
        std::cerr << "Not a pcap file (bad magic number)\n";
        return 1;
    }
    uint32_t linktype = rd.u32(gh + 20);
    if (linktype != 1) {
        std::cerr << "Unsupported link type " << linktype << " (this tool reads Ethernet = 1 only)\n";
        return 1;
    }

    uint64_t total = 0, ipv4 = 0, ipv6 = 0, arp = 0, other_eth = 0;
    uint64_t tcp = 0, udp = 0, icmp = 0, other_ip = 0, syn = 0, bytes = 0, truncated = 0;
    std::map<std::string, uint64_t> src_ips;
    std::map<uint16_t, uint64_t> dst_ports;

    // ---- 2. Loop over packets: 16-byte header + data ----
    uint8_t ph[16];
    while (f.read(reinterpret_cast<char*>(ph), 16)) {
        uint32_t incl_len = rd.u32(ph + 8);
        if (incl_len > 262144) { std::cerr << "Corrupt packet length, stopping\n"; break; }
        std::vector<uint8_t> pkt(incl_len);
        if (incl_len && !f.read(reinterpret_cast<char*>(pkt.data()), incl_len)) {
            ++truncated;
            break;
        }
        ++total;
        bytes += incl_len;
        if (incl_len < 14) { ++other_eth; continue; }

        // ---- 3. Ethernet header: 14 bytes. Bytes 12-13 = type ----
        uint16_t eth_type = be16(&pkt[12]);
        size_t off = 14;
        if (eth_type == 0x8100 && incl_len >= 18) {  // VLAN tag: skip 4 bytes
            eth_type = be16(&pkt[16]);
            off = 18;
        }
        if (eth_type == 0x0806) { ++arp; continue; }
        if (eth_type == 0x86DD) { ++ipv6; continue; }
        if (eth_type != 0x0800) { ++other_eth; continue; }

        // ---- 4. IPv4 header ----
        if (incl_len < off + 20) { ++other_eth; continue; }
        const uint8_t* ip = &pkt[off];
        ++ipv4;
        size_t ihl = (size_t)(ip[0] & 0x0F) * 4;  // header length in bytes
        uint8_t proto = ip[9];
        ++src_ips[ip_to_string(ip + 12)];

        // ---- 5. TCP / UDP / ICMP ----
        const uint8_t* l4 = ip + ihl;
        size_t l4_avail = (off + ihl <= incl_len) ? incl_len - off - ihl : 0;
        if (proto == 6) {
            ++tcp;
            if (l4_avail >= 14) {
                ++dst_ports[be16(l4 + 2)];
                uint8_t flags = l4[13];
                if ((flags & 0x02) && !(flags & 0x10)) ++syn;  // SYN without ACK = new connection
            }
        } else if (proto == 17) {
            ++udp;
            if (l4_avail >= 4) ++dst_ports[be16(l4 + 2)];
        } else if (proto == 1) {
            ++icmp;
        } else {
            ++other_ip;
        }
    }

    // ---- 6. Report ----
    std::cout << "File: " << argv[1] << "\n";
    std::cout << "Total packets: " << total << "  (" << bytes << " bytes captured)\n";
    std::cout << "IPv4: " << ipv4 << "  IPv6: " << ipv6 << "  ARP: " << arp << "  Other: " << other_eth << "\n";
    std::cout << "TCP: " << tcp << "  UDP: " << udp << "  ICMP: " << icmp << "  Other IP: " << other_ip << "\n";
    std::cout << "New TCP connections (SYN): " << syn << "\n";
    std::cout << "\nTop source IPs:\n";
    print_top(src_ips, 5);
    std::cout << "\nTop destination ports:\n";
    print_top(dst_ports, 5);
    if (truncated) std::cout << "\nWarning: file ended in the middle of a packet\n";
    return 0;
}
