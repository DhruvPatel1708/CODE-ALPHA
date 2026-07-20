# CODE-ALPHA

TASKI 1: Basic Network Sniffer


How it works:
A typical packet contains layers, and Scapy represents those layers directly, such as Ethernet, IP, TCP/UDP/ICMP, and optional raw application data; its docs show packets stacked with / and dissected layer by layer. packet.summary() gives a one-line view, while show() or show2() provides a more detailed breakdown of headers and computed values.


In the script, pkt.haslayer(TCP) or pkt.haslayer(UDP) checks which transport protocol is present, pkt[IP].src and pkt[IP].dst read IP addresses, and pkt[Raw].load accesses payload bytes when available. Scapy also documents field access by layer name and notes that .payload moves to the next layer in the packet


Running it:
Install Scapy with pip install scapy, then run the script with admin/root privileges if your OS requires it for sniffing. Scapy can sniff on a specific interface using iface="eth0" or similar, and if no interface is given it uses the default configured interface.





TASK 2: Phishing Awareness Training.





TASK 3: Secure Coding Review


How to use it:Install Scapy first, because packet sniffing tutorials and examples rely on it as the packet capture and dissection library. Live sniffing commonly needs root or administrator privileges, and tutorials also show using filters like ip or tcp with sniff().



Commands:
Install: pip install scapy


Live capture: sudo python sniffer.py count 20 filter tcp


Specific interface: sudo python sniffer.py iface eth0 count 20


Offline PCAP analysis: python sniffer.py offline capture.pcap


