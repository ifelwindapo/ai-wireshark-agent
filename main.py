
import subprocess
import csv
import io

from pathlib import Path
from collections import Counter


# ==========================================
# CONFIGURATION
# ==========================================

TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"


# ==========================================
# 1. TSHARK CONNECTION
# ==========================================

def check_tshark():
    """Check whether Python can communicate with TShark."""

    result = subprocess.run(
        [TSHARK_PATH, "-v"],
        capture_output=True,
        text=True,
        check=True
    )

    print("Connected to:", result.stdout.splitlines()[0])


# ==========================================
# 2. NETWORK INTERFACE DISCOVERY
# ==========================================

def list_network_interfaces():
    """Retrieve available network interfaces."""

    result = subprocess.run(
        [TSHARK_PATH, "-D"],
        capture_output=True,
        text=True,
        check=True
    )

    interfaces = result.stdout.strip().splitlines()

    print("\nAvailable Network Interfaces:")

    for interface in interfaces:
        print(interface)

    return interfaces


# ==========================================
# 3. PACKET CAPTURE EXTRACTION
# ==========================================


def read_packet_capture(capture_path, limit=10):
    """Extract structured packet information from a capture."""

    capture_path = Path(capture_path)

    if not capture_path.is_file():
        raise FileNotFoundError(
            f"Capture file not found: {capture_path}"
        )

    command = [
        TSHARK_PATH,
        "-r", str(capture_path)
    ]

    # Apply a packet limit only when one is provided.
    if limit is not None:
        command.extend(["-c", str(limit)])

    command.extend([
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d",

        # Packet information
        "-e", "frame.number",
        "-e", "frame.time",
        "-e", "ip.src",
        "-e", "ipv6.src",
        "-e", "ip.dst",
        "-e", "ipv6.dst",
        "-e", "frame.protocols",
        "-e", "frame.len",

        # DNS information
        "-e", "dns.qry.name",
        "-e", "dns.qry.type",
        "-e", "dns.flags.response",
        "-e", "udp.srcport",
        "-e", "udp.dstport"
    ])

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"TShark error: {result.stderr}"
        )

    packets = list(
        csv.DictReader(io.StringIO(result.stdout))
    )

    return packets



# ==========================================
# 4. DNS TRAFFIC ANALYSIS
# ==========================================


def summarize_dns_activity(packets):
    """Summarize DNS queries, responses, and domains."""

    # Identify DNS packets using TShark's Boolean values
    dns_packets = [
        packet for packet in packets
        if packet.get("dns.flags.response", "").lower()
        in ("true", "false")
    ]

    # Count DNS queries
    queries = sum(
        packet["dns.flags.response"].lower() == "false"
        for packet in dns_packets
    )

    # Count DNS responses
    responses = sum(
        packet["dns.flags.response"].lower() == "true"
        for packet in dns_packets
    )

    # Count domain names in DNS queries only
    domains = Counter(
        packet["dns.qry.name"]
        for packet in dns_packets
        if packet.get("dns.flags.response", "").lower() == "false"
        and packet.get("dns.qry.name")
    )

    print("\nDNS Activity Summary")
    print("--------------------")

    print(f"DNS packets: {len(dns_packets)}")
    print(f"DNS queries: {queries}")
    print(f"DNS responses: {responses}")

    print("\nMost frequent queried domains:")

    for domain, count in domains.most_common(10):
        print(f"{domain}: {count}")

    return {
        "dns_packets": len(dns_packets),
        "queries": queries,
        "responses": responses,
        "domains": dict(domains)
    }




# ==========================================
# 5. TCP RETRANSMISSION ANALYSIS
# ==========================================

def analyze_tcp_retransmissions(capture_path):
    """Identify and summarize TCP retransmission indicators."""

    capture_path = Path(capture_path)

    if not capture_path.is_file():
        raise FileNotFoundError(
            f"Capture file not found: {capture_path}"
        )

    command = [
        TSHARK_PATH,
        "-r", str(capture_path),

        # Select packets identified as TCP retransmissions
        "-Y", "tcp.analysis.retransmission",

        # Return structured fields
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d",

        "-e", "frame.number",
        "-e", "frame.time",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "ipv6.src",
        "-e", "ipv6.dst",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "tcp.stream",
        "-e", "tcp.analysis.retransmission"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"TShark TCP analysis error: {result.stderr}"
        )

    retransmissions = list(
        csv.DictReader(io.StringIO(result.stdout))
    )

    print(f"\nAnalyzing capture: {capture_path}")
    print("\nTCP Retransmission Analysis")
    print("---------------------------")
    print(f"Retransmissions detected: {len(retransmissions)}")

    if retransmissions:
        print("\nRetransmission details:")

        for packet in retransmissions:
            print(packet)
    else:
        print("No TCP retransmissions were identified.")

    return {
        "retransmission_count": len(retransmissions),
        "packets": retransmissions
    }




# ==========================================
# 6. TCP HANDSHAKE ANALYSIS
# ==========================================

def analyze_tcp_handshakes(capture_path):
    """Analyze TCP SYN and SYN-ACK packets."""

    capture_path = Path(capture_path)

    if not capture_path.is_file():
        raise FileNotFoundError(
            f"Capture file not found: {capture_path}"
        )

    command = [
        TSHARK_PATH,
        "-r", str(capture_path),

        # Select TCP packets with the SYN flag
        "-Y", "tcp.flags.syn == 1",

        # Extract structured information
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d",

        "-e", "frame.number",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "ipv6.src",
        "-e", "ipv6.dst",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "tcp.stream",
        "-e", "tcp.flags.syn",
        "-e", "tcp.flags.ack"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"TShark handshake analysis error: {result.stderr}"
        )

    syn_packets = list(
        csv.DictReader(io.StringIO(result.stdout))
    )

    # Identify connection requests (SYN without ACK)
    syn_requests = [
        packet for packet in syn_packets
        if packet.get("tcp.flags.ack") in ("0", "False", "")
    ]

    # Identify server responses (SYN and ACK)
    syn_ack_packets = [
        packet for packet in syn_packets
        if packet.get("tcp.flags.ack") in ("1", "True")
    ]

    print("\nTCP Handshake Analysis")
    print("----------------------")

    print(f"SYN requests: {len(syn_requests)}")
    print(f"SYN-ACK responses: {len(syn_ack_packets)}")

    print("\nSYN Request Details:")

    for packet in syn_requests:
        print(packet)

    print("\nSYN-ACK Response Details:")

    for packet in syn_ack_packets:
        print(packet)

    return {
        "syn_requests": len(syn_requests),
        "syn_ack_responses": len(syn_ack_packets),
        "syn_packets": syn_packets
    }




# ==========================================
# 7. PROTOCOL DISTRIBUTION ANALYSIS
# ==========================================

def analyze_protocol_distribution(capture_path):
    """Count packets by their most specific dissected protocol."""

    capture_path = Path(capture_path)

    if not capture_path.is_file():
        raise FileNotFoundError(
            f"Capture file not found: {capture_path}"
        )

    command = [
        TSHARK_PATH,
        "-r", str(capture_path),
        "-T", "fields",
        "-E", "occurrence=f",
        "-e", "frame.protocols"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"TShark protocol analysis error: {result.stderr}"
        )

    protocol_counts = Counter()

    # Each output line represents one packet.
    for line in result.stdout.splitlines():

        protocol_stack = line.strip()

        if not protocol_stack:
            protocol_counts["unknown"] += 1
            continue

        # Use the most specific protocol in the stack.
        protocols = protocol_stack.split(":")
        protocol = protocols[-1].lower()

        protocol_counts[protocol] += 1

    total_packets = sum(protocol_counts.values())

    percentages = {}

    if total_packets > 0:
        percentages = {
            protocol: round((count / total_packets) * 100, 2)
            for protocol, count in protocol_counts.items()
        }

    print(f"\nAnalyzing protocols in: {capture_path}")
    print("\nProtocol Distribution")
    print("---------------------")
    print(f"Total packets: {total_packets}")

    for protocol, count in protocol_counts.most_common():
        percentage = percentages[protocol]

        print(
            f"{protocol.upper()}: "
            f"{count} packets ({percentage}%)"
        )

    return {
        "total_packets": total_packets,
        "protocol_counts": dict(protocol_counts),
        "protocol_percentages": percentages
    }



# ==========================================
# 8. IP ADDRESS ANALYSIS
# ==========================================

def analyze_ip_addresses(capture_path):
    """Analyze source and destination IP address activity."""

    capture_path = Path(capture_path)

    if not capture_path.is_file():
        raise FileNotFoundError(
            f"Capture file not found: {capture_path}"
        )

    command = [
        TSHARK_PATH,
        "-r", str(capture_path),
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d",
        "-E", "occurrence=f",

        # IPv4 and IPv6 source and destination addresses
        "-e", "ip.src",
        "-e", "ipv6.src",
        "-e", "ip.dst",
        "-e", "ipv6.dst"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"TShark IP analysis error: {result.stderr}"
        )

    packets = list(
        csv.DictReader(io.StringIO(result.stdout))
    )

    # Store activity for each IP address.
    ip_activity = {}

    for packet in packets:

        src_ip = packet.get("ip.src") or packet.get("ipv6.src")
        dst_ip = packet.get("ip.dst") or packet.get("ipv6.dst")

        # Count packets sent by the source address.
        if src_ip:
            if src_ip not in ip_activity:
                ip_activity[src_ip] = {
                    "packets_sent": 0,
                    "packets_received": 0
                }

            ip_activity[src_ip]["packets_sent"] += 1

        # Count packets received by the destination address.
        if dst_ip:
            if dst_ip not in ip_activity:
                ip_activity[dst_ip] = {
                    "packets_sent": 0,
                    "packets_received": 0
                }

            ip_activity[dst_ip]["packets_received"] += 1

    # Calculate total appearances for each address.
    for address in ip_activity:
        sent = ip_activity[address]["packets_sent"]
        received = ip_activity[address]["packets_received"]

        ip_activity[address]["total_packets"] = sent + received

    # Rank addresses by total packet appearances.
    ranked_addresses = sorted(
        ip_activity.items(),
        key=lambda item: item[1]["total_packets"],
        reverse=True
    )

    total_packets = len(packets)
    unique_addresses = len(ip_activity)

    print(f"\nAnalyzing IP addresses in: {capture_path}")
    print("\nIP Address Analysis")
    print("-------------------")
    print(f"Total packets analyzed: {total_packets}")
    print(f"Unique IP addresses: {unique_addresses}")

    print("\nIP Address Activity:")

    for address, statistics in ranked_addresses:
        print(f"\nIP Address: {address}")
        print(f"Packets sent: {statistics['packets_sent']}")
        print(f"Packets received: {statistics['packets_received']}")
        print(f"Total appearances: {statistics['total_packets']}")

    return {
        "total_packets": total_packets,
        "unique_ip_addresses": unique_addresses,
        "ip_activity": ip_activity
    }




# ==========================================
# 9. CONVERSATION ANALYSIS
# ==========================================

def summarize_conversations(capture_path):
    capture_path = Path(capture_path)

    if not capture_path.is_file():
        raise FileNotFoundError(f"Capture file not found: {capture_path}")

    command = [
        TSHARK_PATH, "-r", str(capture_path),
        "-Y", "tcp or udp",
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d",
        "-e", "ip.src",
        "-e", "ipv6.src",
        "-e", "ip.dst",
        "-e", "ipv6.dst",
        "-e", "tcp.srcport",
        "-e", "udp.srcport",
        "-e", "tcp.dstport",
        "-e", "udp.dstport",
        "-e", "frame.protocols",
        "-e", "frame.len"
    ]

    result = subprocess.run(command, capture_output=True, text=True)

    if result.returncode != 0:
        raise RuntimeError(f"TShark conversation analysis error: {result.stderr}")

    packets = list(csv.DictReader(io.StringIO(result.stdout)))

    conversations = {}

    for packet in packets:
        src_ip = packet.get("ip.src") or packet.get("ipv6.src")
        dst_ip = packet.get("ip.dst") or packet.get("ipv6.dst")

        src_port = packet.get("tcp.srcport") or packet.get("udp.srcport")
        dst_port = packet.get("tcp.dstport") or packet.get("udp.dstport")

        if not src_ip or not dst_ip:
            continue

        protocol = "TCP" if packet.get("tcp.srcport") or packet.get("tcp.dstport") else "UDP"

        src_endpoint = f"{src_ip}:{src_port or 'N/A'}"
        dst_endpoint = f"{dst_ip}:{dst_port or 'N/A'}"

        endpoints = tuple(sorted([src_endpoint, dst_endpoint]))

        conversation_key = (protocol, endpoints)

        if conversation_key not in conversations:
            conversations[conversation_key] = {
                "protocol": protocol,
                "endpoints": endpoints,
                "packets": 0,
                "bytes": 0
            }

        conversations[conversation_key]["packets"] += 1
        conversations[conversation_key]["bytes"] += int(packet["frame.len"])

    print(f"\nAnalyzing conversations in: {capture_path}")
    print("\nNetwork Conversation Summary")
    print("-----------------------------")

    for conversation in conversations.values():
        print(f"\nProtocol: {conversation['protocol']}")
        print(f"Endpoints: {conversation['endpoints'][0]} <-> {conversation['endpoints'][1]}")
        print(f"Packets exchanged: {conversation['packets']}")
        print(f"Total bytes: {conversation['bytes']}")

    print(f"\nTotal conversations: {len(conversations)}")

    return conversations



# ==========================================
# 10. MAIN APPLICATION
# ==========================================

if __name__ == "__main__":

    try:
        # Verify TShark connection
        check_tshark()

        # ----------------------------------
        # DNS ANALYSIS
        # ----------------------------------

        capture_file = "data/captures/dns.cap"

        packets = read_packet_capture(capture_file)

        print(f"\nPackets extracted: {len(packets)}")

        for packet in packets:
            print(packet)

        dns_summary = summarize_dns_activity(packets)

        # ----------------------------------
        # TCP ANALYSIS
        # ----------------------------------

        tcp_capture_file = "data/captures/tcp-ecn-sample.pcap"

        tcp_summary = analyze_tcp_retransmissions(
            tcp_capture_file
        )
        handshake_summary = analyze_tcp_handshakes(
            tcp_capture_file
        )

        conversation_summary = summarize_conversations(tcp_capture_file)

        dns_conversation_summary = summarize_conversations(capture_file)

        # ----------------------------------
        # PROTOCOL DISTRIBUTION ANALYSIS
        # ----------------------------------

        dns_protocol_summary = analyze_protocol_distribution(
            capture_file
        )

        tcp_protocol_summary = analyze_protocol_distribution(
            tcp_capture_file
        )

        # ----------------------------------
        # IP ADDRESS ANALYSIS
        # ----------------------------------

        dns_ip_summary = analyze_ip_addresses(
            capture_file
        )

        tcp_ip_summary = analyze_ip_addresses(
            tcp_capture_file
        )


    except (FileNotFoundError, RuntimeError,
            subprocess.CalledProcessError) as error:

        print(f"\nApplication error: {error}")

