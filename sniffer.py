from scapy.all import sniff, IP, TCP, UDP, Raw
def analyze_packet(packet):
    print("=" * 60)
    if packet.haslayer(IP):
        ip = packet[IP]
        print(f"Source IP      : {ip.src}")
        print(f"Destination IP : {ip.dst}")
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        print("Protocol       : TCP")
        print(f"Src Port       : {tcp.sport}")
        print(f"Dst Port       : {tcp.dport}")

    elif packet.haslayer(UDP):
        udp = packet[UDP]
        print("Protocol       : UDP")
        print(f"Src Port       : {udp.sport}")
        print(f"Dst Port       : {udp.dport}")

    if packet.haslayer(Raw):
        print(f"Payload        : {packet[Raw].load[:50]}")

def main():
    print("Starting Sniffer...")
    sniff(prn=analyze_packet, store=False)

main()