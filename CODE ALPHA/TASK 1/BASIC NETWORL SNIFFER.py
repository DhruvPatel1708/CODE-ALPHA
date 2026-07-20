from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime

def protocol_name(pkt):
    if pkt.haslayer(TCP):
        return "TCP"
    elif pkt.haslayer(UDP):
        return "UDP"
    elif pkt.haslayer(ICMP):
        return "ICMP"
    elif pkt.haslayer(IP):
        return f"IP(proto={pkt[IP].proto})"
    return "OTHER"

def decode_payload(payload_bytes, limit=64):
    if not payload_bytes:
        return "No payload"

    sample = payload_bytes[:limit]
    hex_part = sample.hex()

    try:
        text_part = sample.decode("utf-8", errors="replace")
    except Exception:
        text_part = "<non-text>"

    return f"hex={hex_part} | text={text_part}"

def analyze_packet(pkt):
    print("\n" + "=" * 80)
    print(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    if pkt.haslayer(IP):
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        proto = protocol_name(pkt)

        print(f"Source IP      : {src_ip}")
        print(f"Destination IP : {dst_ip}")
        print(f"Protocol       : {proto}")

        if pkt.haslayer(TCP):
            print(f"Source Port    : {pkt[TCP].sport}")
            print(f"Dest Port      : {pkt[TCP].dport}")
            print(f"Flags          : {pkt[TCP].flags}")
        elif pkt.haslayer(UDP):
            print(f"Source Port    : {pkt[UDP].sport}")
            print(f"Dest Port      : {pkt[UDP].dport}")
        elif pkt.haslayer(ICMP):
            print(f"ICMP Type      : {pkt[ICMP].type}")
            print(f"ICMP Code      : {pkt[ICMP].code}")

        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)
            print(f"Payload Length : {len(payload)} bytes")
            print(f"Payload Sample : {decode_payload(payload)}")
        else:
            next_layer = pkt[IP].payload
            print(f"Next Layer     : {next_layer.__class__.__name__}")
            print("Payload        : No Raw payload")

        print("\nPacket Summary:")
        print(pkt.summary())
    else:
        print("Non-IP packet captured")
        print(pkt.summary())

def main():
    print("Starting packet capture...")
    print("Press Ctrl+C to stop.\n")

    sniff(
        prn=analyze_packet,
        store=False,
        filter="ip",
        count=20
    )

if __name__ == "__main__":
    main()