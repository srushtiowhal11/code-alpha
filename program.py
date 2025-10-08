
from scapy.all import sniff, IP, TCP, UDP, ICMP
import sys

def packet_handler(packet):
    """
    Callback function to process each captured packet.
    Prints a summary of the packet.
    """
    if IP in packet:
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        protocol = ip_layer.proto
        
        print(f"Packet: {src_ip} -> {dst_ip} (Protocol: {protocol})")
        
        # Additional details based on protocol
        if TCP in packet:
            tcp_layer = packet[TCP]
            print(f"  TCP - Src Port: {tcp_layer.sport}, Dst Port: {tcp_layer.dport}")
        elif UDP in packet:
            udp_layer = packet[UDP]
            print(f"  UDP - Src Port: {udp_layer.sport}, Dst Port: {udp_layer.dport}")
        elif ICMP in packet:
            print(f"  ICMP - Type: {packet[ICMP].type}")
        
        print("---")  # Separator for readability

def main(interface=None, count=10):
    """
    Main function to start packet capture.
    
    Args:
    - interface (str): Network interface to sniff on (e.g., 'eth0', 'wlan0'). If None, uses default.
    - count (int): Number of packets to capture before stopping. Set to 0 for infinite.
    """
    print(f"Starting packet capture on interface: {interface or 'default'}")
    print(f"Capturing {count if count > 0 else 'unlimited'} packets...\n")
    
    # Sniff packets with the callback handler
    packets = sniff(iface=interface, prn=packet_handler, count=count, timeout=30 if count == 0 else None)
    
    print(f"\nCapture complete. Total packets: {len(packets)}")

if _name_ == "_main_":
    # Example usage: python capture.py [interface] [count]
    # e.g., python capture.py eth0 50
    interface = sys.argv[1] if len(sys.argv) > 1 else None
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 10  # Default to 10 packets
    
    main(interface, count)
