import socket
import time
import argparse
from datetime import datetime
from collections import Counter

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, DNS, Raw
    USE_SCAPY = True
except ImportError:
    USE_SCAPY = False


def get_protocol_name(proto):
    proto_map = {1: "ICMP", 6: "TCP", 17: "UDP"}
    return proto_map.get(proto, "OTHER")


def get_service(port):
    services = {
        80: "HTTP",
        443: "HTTPS",
        22: "SSH",
        21: "FTP",
        53: "DNS"
    }
    return services.get(port, "")


class Stats:
    def __init__(self):
        self.total_packets = 0
        self.protocols = Counter()
        self.start_time = time.time()

    def update(self, packet_info):
        self.total_packets += 1
        self.protocols[packet_info["protocol"]] += 1

    def show(self):
        duration = time.time() - self.start_time

        print("\n===== SUMMARY =====")
        print(f"Total Packets : {self.total_packets}")
        print(f"Time Duration : {duration:.2f} seconds")

        print("\nProtocol Count:")
        for proto, count in self.protocols.items():
            print(f"{proto}: {count}")


def print_packet(count, info):
    print(f"\nPacket #{count}")
    print("-" * 40)
    print(f"Time       : {info['time']}")
    print(f"Protocol   : {info['protocol']}")
    print(f"Source     : {info['src_ip']}:{info.get('src_port', '-')}")
    print(f"Destination: {info['dst_ip']}:{info.get('dst_port', '-')}")
    print(f"Length     : {info['length']} bytes")

    if info.get("extra"):
        print(f"Info       : {info['extra']}")


class Sniffer:

    def __init__(self, count):
        self.count = count
        self.stats = Stats()
        self.packet_no = 0

    def process_packet(self, pkt):
        self.packet_no += 1

        info = {
            "time": datetime.now().strftime("%H:%M:%S"),
            "protocol": "UNKNOWN",
            "src_ip": "",
            "dst_ip": "",
            "length": len(pkt)
        }

        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            info["protocol"] = "ARP"
            info["src_ip"] = arp.psrc
            info["dst_ip"] = arp.pdst
            info["extra"] = "ARP Request/Reply"

        elif pkt.haslayer(IP):
            ip = pkt[IP]
            info["src_ip"] = ip.src
            info["dst_ip"] = ip.dst

            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                info["protocol"] = "TCP"
                info["src_port"] = tcp.sport
                info["dst_port"] = tcp.dport
                info["extra"] = get_service(tcp.dport)

            elif pkt.haslayer(UDP):
                udp = pkt[UDP]
                info["protocol"] = "UDP"
                info["src_port"] = udp.sport
                info["dst_port"] = udp.dport

                if pkt.haslayer(DNS):
                    info["protocol"] = "DNS"
                    info["extra"] = "DNS Query/Response"

            elif pkt.haslayer(ICMP):
                info["protocol"] = "ICMP"

        if pkt.haslayer(Raw):
            info["extra"] = str(pkt[Raw].load[:30])

        self.stats.update(info)
        print_packet(self.packet_no, info)

    def start(self):
        print("\nStarting Packet Capture...\n")

        sniff(
            prn=self.process_packet,
            count=self.count,
            store=False
        )

        self.stats.show()


def raw_capture(count):
    print("\nUsing Raw Socket Capture...\n")

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    stats = Stats()

    for i in range(count):
        raw_data, _ = sock.recvfrom(65535)

        info = {
            "time": datetime.now().strftime("%H:%M:%S"),
            "protocol": "RAW",
            "src_ip": "Unknown",
            "dst_ip": "Unknown",
            "length": len(raw_data)
        }

        stats.update(info)
        print_packet(i + 1, info)

    stats.show()


def main():
    parser = argparse.ArgumentParser(description="Simple Packet Analyzer")
    parser.add_argument("-c", "--count", type=int, default=10,
                        help="Number of packets to capture")
    args = parser.parse_args()

    print("=== Network Packet Analyzer ===")

    if USE_SCAPY:
        print("Using Scapy...\n")
        sniffer = Sniffer(args.count)
        sniffer.start()
    else:
        print("Scapy not found, using raw socket...\n")
        raw_capture(args.count)


if __name__ == "__main__":
    main()