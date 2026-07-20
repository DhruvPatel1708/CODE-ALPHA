from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime
import argparse

def get_protocol(pkt):
    if pkt.haslayer(TCP):
        return "TCP"
    if pkt.haslayer(UDP):
        return "UDP"
    if pkt.haslayer(ICMP):
        return "ICMP"
    if pkt.haslayer(IP):
        return f"IP({pkt[IP].proto})"
    return "OTHER"

def payload_preview(pkt, size=48):
    if pkt.haslayer(Raw):
        data = bytes(pkt[Raw].load[:size])
        hex_view = data.hex()
        text_view = data.decode("utf-8", errors="replace")
        return f"hex={hex_view} | text={text_view}"
    return "No raw payload"

def analyze_packet(pkt):
    print("\n" + "=" * 70)
    print("Timestamp:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    if pkt.haslayer(IP):
        print("Source IP      :", pkt[IP].src)
        print("Destination IP :", pkt[IP].dst)
        print("Protocol       :", get_protocol(pkt))

        if pkt.haslayer(TCP):
            print("Source Port    :", pkt[TCP].sport)
            print("Dest Port      :", pkt[TCP].dport)
            print("TCP Flags      :", pkt[TCP].flags)

        elif pkt.haslayer(UDP):
            print("Source Port    :", pkt[UDP].sport)
            print("Dest Port      :", pkt[UDP].dport)

        elif pkt.haslayer(ICMP):
            print("ICMP Type      :", pkt[ICMP].type)
            print("ICMP Code      :", pkt[ICMP].code)

        print("Payload        :", payload_preview(pkt))
        print("Summary        :", pkt.summary())
    else:
        print("Non-IP packet  :", pkt.summary())

def main():
    parser = argparse.ArgumentParser(description="Simple Python Packet Sniffer and Analyzer")
    parser.add_argument("--count", type=int, default=10, help="Number of packets to capture")
    parser.add_argument("--filter", type=str, default="ip", help="BPF filter, e.g. ip, tcp, udp")
    parser.add_argument("--iface", type=str, default=None, help="Interface name")
    parser.add_argument("--offline", type=str, default=None, help="Read packets from a PCAP file")
    args = parser.parse_args()

    print("Starting packet analysis...")

    if args.offline:
        sniff(offline=args.offline, prn=analyze_packet, store=False)
    else:
        sniff(
            iface=args.iface,
            filter=args.filter,
            prn=analyze_packet,
            count=args.count,
            store=False
        )

if __name__ == "__main__":
    main()