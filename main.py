
import subprocess
import csv
import io
import re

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
        "-e", "frame.time_epoch",
        "-e", "ip.src",
        "-e", "ipv6.src",
        "-e", "ip.dst",
        "-e", "ipv6.dst",
        "-e", "frame.protocols",
        "-e", "frame.len",

        # DNS information
        "-e", "dns.id",
        "-e", "dns.qry.name",
        "-e", "dns.qry.type",
        "-e", "dns.flags.response",
        "-e", "dns.flags.rcode",
        "-e", "dns.count.answers",
        "-e", "dns.resp.type",
        "-e", "dns.a",
        "-e", "dns.aaaa",
        "-e", "dns.ptr.domain_name",
        "-e", "dns.time",
        "-e", "udp.srcport",
        "-e", "udp.dstport",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport"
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
    """
    Summarize DNS queries/responses and correlate only when the transaction
    ID, reversed endpoints/ports, query name, and query type all agree.
    """

    dns_packets = [
        packet for packet in packets
        if packet.get("dns.flags.response", "").strip().lower()
        in ("true", "false", "1", "0")
    ]
    queries = [
        packet for packet in dns_packets
        if packet.get("dns.flags.response", "").strip().lower() in ("false", "0")
    ]
    responses = [
        packet for packet in dns_packets
        if packet.get("dns.flags.response", "").strip().lower() in ("true", "1")
    ]

    domains = Counter(
        packet.get("dns.qry.name", "").strip()
        for packet in queries if packet.get("dns.qry.name", "").strip()
    )

    record_type_names = {
        "1": "A", "2": "NS", "5": "CNAME", "6": "SOA",
        "12": "PTR", "15": "MX", "16": "TXT", "28": "AAAA",
        "29": "LOC", "33": "SRV", "41": "OPT", "255": "ANY",
        "srv": "SRV",
    }
    response_code_names = {
        "0": "NOERROR", "1": "FORMERR", "2": "SERVFAIL",
        "3": "NXDOMAIN", "4": "NOTIMP", "5": "REFUSED",
    }

    def split_values(value):
        return [
            item.strip() for item in re.split(r"[,;]", str(value or ""))
            if item.strip()
        ]

    def normalize_type(raw):
        raw = str(raw or "").strip()
        return record_type_names.get(raw.lower(), raw or "unknown")

    query_types = Counter()
    response_types = Counter()
    response_codes = Counter()
    answer_counts = Counter()
    response_times = []

    for packet in queries:
        for raw_type in split_values(packet.get("dns.qry.type", "")):
            query_types[normalize_type(raw_type)] += 1

    for packet in responses:
        for raw_type in split_values(packet.get("dns.resp.type", "")):
            response_types[normalize_type(raw_type)] += 1

        raw_code = packet.get("dns.flags.rcode", "").strip()
        label = response_code_names.get(raw_code, f"UNKNOWN ({raw_code})") if raw_code else "not available"
        response_codes[label] += 1

        raw_answers = packet.get("dns.count.answers", "").strip()
        try:
            answer_counts[int(raw_answers)] += 1
        except (TypeError, ValueError):
            answer_counts["not available"] += 1

        try:
            response_times.append(float(packet["dns.time"]))
        except (KeyError, TypeError, ValueError):
            pass

    def endpoint(packet, direction):
        if direction == "source":
            address = packet.get("ip.src") or packet.get("ipv6.src") or ""
            port = packet.get("udp.srcport") or packet.get("tcp.srcport") or ""
        else:
            address = packet.get("ip.dst") or packet.get("ipv6.dst") or ""
            port = packet.get("udp.dstport") or packet.get("tcp.dstport") or ""
        return address, port

    def correlation_key(packet, is_response):
        source = endpoint(packet, "source")
        destination = endpoint(packet, "destination")
        if is_response:
            source, destination = destination, source

        dns_id = packet.get("dns.id", "").strip()
        domain = packet.get("dns.qry.name", "").strip().lower()
        query_type = packet.get("dns.qry.type", "").strip()

        # Incomplete keys are deliberately not correlated.
        if not all((dns_id, source[0], source[1],
                    destination[0], destination[1], domain, query_type)):
            return None

        return dns_id, source, destination, domain, query_type

    response_index = {}
    for packet in responses:
        key = correlation_key(packet, is_response=True)
        if key is not None:
            response_index.setdefault(key, []).append(packet)

    for items in response_index.values():
        items.sort(key=lambda p: int(p.get("frame.number") or 0))

    correlations = []
    matched_frames = set()

    for query in sorted(queries, key=lambda p: int(p.get("frame.number") or 0)):
        query_frame = int(query.get("frame.number") or 0)
        key = correlation_key(query, is_response=False)
        candidates = response_index.get(key, []) if key else []
        match = next(
            (
                candidate for candidate in candidates
                if int(candidate.get("frame.number") or 0) > query_frame
                and int(candidate.get("frame.number") or 0) not in matched_frames
            ),
            None
        )

        if match:
            response_frame = int(match.get("frame.number") or 0)
            matched_frames.add(response_frame)
            raw_code = match.get("dns.flags.rcode", "").strip()
            code_label = response_code_names.get(raw_code, f"UNKNOWN ({raw_code})") if raw_code else "not available"
            raw_answers = match.get("dns.count.answers", "").strip()
            try:
                answer_count = int(raw_answers) if raw_answers else None
            except ValueError:
                answer_count = None
            try:
                response_time = float(match["dns.time"])
            except (KeyError, TypeError, ValueError):
                response_time = None

            correlations.append({
                "query_frame": query_frame,
                "response_frame": response_frame,
                "dns_id": query.get("dns.id", ""),
                "domain": query.get("dns.qry.name", ""),
                "query_type": normalize_type(query.get("dns.qry.type", "")),
                "response_code": code_label,
                "answer_count": answer_count,
                "dns_response_time": response_time,
                "status": "correlated response observed",
            })
        else:
            correlations.append({
                "query_frame": query_frame,
                "response_frame": None,
                "dns_id": query.get("dns.id", ""),
                "domain": query.get("dns.qry.name", ""),
                "query_type": normalize_type(query.get("dns.qry.type", "")),
                "response_code": None,
                "answer_count": None,
                "dns_response_time": None,
                "status": "no matching response found in capture",
            })

    unmatched_responses = [
        {
            "response_frame": int(packet.get("frame.number") or 0),
            "dns_id": packet.get("dns.id", ""),
            "domain": packet.get("dns.qry.name", ""),
            "response_code": packet.get("dns.flags.rcode", ""),
        }
        for packet in responses
        if int(packet.get("frame.number") or 0) not in matched_frames
    ]

    matched_count = sum(
        item["status"] == "correlated response observed"
        for item in correlations
    )
    unmatched_query_count = len(queries) - matched_count

    print("\nDNS Activity Summary")
    print("--------------------")
    print(f"DNS packets: {len(dns_packets)}")
    print(f"DNS queries: {len(queries)}")
    print(f"DNS responses: {len(responses)}")

    print("\nMost frequent queried domains:")
    for domain, count in domains.most_common(10):
        print(f"{domain}: {count}")

    print("\nDNS response codes:")
    for label, count in response_codes.items():
        print(f"{label}: {count}")

    print("\nDNS query record types:")
    for record_type, count in query_types.items():
        print(f"{record_type}: {count}")

    print("\nDNS response record types:")
    for record_type, count in response_types.items():
        print(f"{record_type}: {count}")

    print("\nDNS answer-count distribution:")
    for count, occurrences in answer_counts.items():
        print(f"{count} answers: {occurrences} response(s)")

    print("\nDNS query/response correlation:")
    print(f"Queries with a matching response observed: {matched_count}")
    print(f"Queries without a matching response observed: {unmatched_query_count}")
    print(f"Responses without a matched query: {len(unmatched_responses)}")

    print("\nIndividual DNS query/response results:")
    for item in correlations:
        print(
            f"Query frame {item['query_frame']} | "
            f"Response frame {item['response_frame'] or 'not observed'} | "
            f"ID {item['dns_id']} | {item['domain']} ({item['query_type']}) | "
            f"RCODE {item['response_code'] or 'N/A'} | "
            f"Answers {item['answer_count'] if item['answer_count'] is not None else 'N/A'} | "
            f"DNS time {item['dns_response_time'] if item['dns_response_time'] is not None else 'N/A'} | "
            f"{item['status']}"
        )

    return {
        "dns_packets": len(dns_packets),
        "queries": len(queries),
        "responses": len(responses),
        "domains": dict(domains),
        "query_record_types": dict(query_types),
        "response_record_types": dict(response_types),
        "response_codes": dict(response_codes),
        "answer_count_distribution": dict(answer_counts),
        "query_response_correlation": correlations,
        "matched_query_response_count": matched_count,
        "unmatched_query_count": unmatched_query_count,
        "unmatched_responses": unmatched_responses,
        "response_time_count": len(response_times),
        "response_time_min": min(response_times) if response_times else None,
        "response_time_max": max(response_times) if response_times else None,
        "response_time_average": (
            sum(response_times) / len(response_times) if response_times else None
        ),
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
        "-e", "frame.time_epoch",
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
    """Analyze TCP three-way handshake activity."""

    capture_path = Path(capture_path)

    if not capture_path.is_file():
        raise FileNotFoundError(
            f"Capture file not found: {capture_path}"
        )

    command = [
        TSHARK_PATH,
        "-r", str(capture_path),
        "-Y", "tcp",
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
        "-e", "tcp.flags.ack",
        "-e", "tcp.seq_raw",
        "-e", "tcp.ack_raw"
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

    packets = list(
        csv.DictReader(io.StringIO(result.stdout))
    )

    # Group packets by TCP stream.
    streams = {}

    for packet in packets:
        stream_id = packet.get("tcp.stream")

        if stream_id:
            streams.setdefault(stream_id, []).append(packet)

    handshake_attempts = []

    # Analyze each TCP stream.
    for stream_id, stream_packets in streams.items():

        syn_requests = [
            packet for packet in stream_packets
            if packet.get("tcp.flags.syn", "").lower() in ("true", "1")
            and packet.get("tcp.flags.ack", "").lower() in ("false", "0", "")
        ]

        if not syn_requests:
            continue

        syn = min(
            syn_requests,
            key=lambda packet: int(packet["frame.number"])
        )

        client_ip = syn.get("ip.src") or syn.get("ipv6.src")
        server_ip = syn.get("ip.dst") or syn.get("ipv6.dst")
        client_port = syn.get("tcp.srcport")
        server_port = syn.get("tcp.dstport")

        try:
            client_seq = int(syn["tcp.seq_raw"])
        except (ValueError, TypeError, KeyError):
            continue

        expected_client_ack = (client_seq + 1) % (2 ** 32)

        # Find a SYN-ACK in the reverse direction that acknowledges the SYN.
        matching_syn_acks = []

        for packet in stream_packets:

            is_syn = packet.get("tcp.flags.syn", "").lower() in ("true", "1")
            is_ack = packet.get("tcp.flags.ack", "").lower() in ("true", "1")

            packet_src = packet.get("ip.src") or packet.get("ipv6.src")
            packet_dst = packet.get("ip.dst") or packet.get("ipv6.dst")

            reverse_direction = (
                packet_src == server_ip
                and packet_dst == client_ip
                and packet.get("tcp.srcport") == server_port
                and packet.get("tcp.dstport") == client_port
            )

            if not (is_syn and is_ack and reverse_direction):
                continue

            if int(packet["frame.number"]) <= int(syn["frame.number"]):
                continue

            try:
                acknowledged_sequence = int(packet["tcp.ack_raw"])
            except (ValueError, TypeError, KeyError):
                continue

            if acknowledged_sequence == expected_client_ack:
                matching_syn_acks.append(packet)

        if not matching_syn_acks:
            handshake_attempts.append({
                "tcp_stream": stream_id,
                "client": f"{client_ip}:{client_port}",
                "server": f"{server_ip}:{server_port}",
                "syn_frame": syn["frame.number"],
                "status": "SYN sent; SYN-ACK not observed"
            })
            continue

        syn_ack = min(
            matching_syn_acks,
            key=lambda packet: int(packet["frame.number"])
        )

        try:
            server_seq = int(syn_ack["tcp.seq_raw"])
        except (ValueError, TypeError, KeyError):
            continue

        expected_server_ack = (server_seq + 1) % (2 ** 32)
        syn_ack_frame = int(syn_ack["frame.number"])

        # Find the final ACK in the original direction.
        final_ack = None

        for packet in stream_packets:

            frame_number = int(packet["frame.number"])

            is_ack = packet.get("tcp.flags.ack", "").lower() in ("true", "1")
            is_syn = packet.get("tcp.flags.syn", "").lower() in ("true", "1")

            packet_src = packet.get("ip.src") or packet.get("ipv6.src")
            packet_dst = packet.get("ip.dst") or packet.get("ipv6.dst")

            original_direction = (
                packet_src == client_ip
                and packet_dst == server_ip
                and packet.get("tcp.srcport") == client_port
                and packet.get("tcp.dstport") == server_port
            )

            if (
                frame_number <= syn_ack_frame
                or not is_ack
                or is_syn
                or not original_direction
            ):
                continue

            try:
                sequence_number = int(packet["tcp.seq_raw"])
                acknowledgment_number = int(packet["tcp.ack_raw"])
            except (ValueError, TypeError, KeyError):
                continue

            if (
                sequence_number == expected_client_ack
                and acknowledgment_number == expected_server_ack
            ):
                final_ack = packet
                break

        if final_ack:
            status = "Complete three-way handshake observed"
            final_ack_frame = final_ack["frame.number"]
        else:
            status = "SYN-ACK observed; final ACK not confirmed"
            final_ack_frame = None

        handshake_attempts.append({
            "tcp_stream": stream_id,
            "client": f"{client_ip}:{client_port}",
            "server": f"{server_ip}:{server_port}",
            "syn_frame": syn["frame.number"],
            "syn_ack_frame": syn_ack["frame.number"],
            "final_ack_frame": final_ack_frame,
            "status": status
        })

    # Calculate summary statistics.
    completed = [
        attempt for attempt in handshake_attempts
        if attempt["status"] == "Complete three-way handshake observed"
    ]

    unanswered = [
        attempt for attempt in handshake_attempts
        if attempt["status"] == "SYN sent; SYN-ACK not observed"
    ]

    incomplete = [
        attempt for attempt in handshake_attempts
        if attempt["status"] == "SYN-ACK observed; final ACK not confirmed"
    ]

    syn_request_count = sum(
        packet.get("tcp.flags.syn", "").lower() in ("true", "1")
        and packet.get("tcp.flags.ack", "").lower() in ("false", "0", "")
        for packet in packets
    )

    syn_ack_count = sum(
        packet.get("tcp.flags.syn", "").lower() in ("true", "1")
        and packet.get("tcp.flags.ack", "").lower() in ("true", "1")
        for packet in packets
    )

    print()
    print("TCP Handshake Analysis")
    print("----------------------")
    print(f"SYN requests: {syn_request_count}")
    print(f"SYN-ACK responses: {syn_ack_count}")
    print(f"Complete handshakes: {len(completed)}")
    print(f"Incomplete handshakes: {len(incomplete)}")
    print(f"Unanswered SYN requests: {len(unanswered)}")

    print()
    print("Handshake Details:")

    for attempt in handshake_attempts:
        print()
        print(f"TCP Stream: {attempt['tcp_stream']}")
        print(f"Client: {attempt['client']}")
        print(f"Server: {attempt['server']}")
        print(f"Status: {attempt['status']}")

        if attempt.get("final_ack_frame"):
            print(f"Final ACK frame: {attempt['final_ack_frame']}")

    return {
        "syn_requests": syn_request_count,
        "syn_ack_responses": syn_ack_count,
        "syn_packets": [
            packet for packet in packets
            if packet.get("tcp.flags.syn", "").lower() in ("true", "1")
        ],
        "completed_handshakes": len(completed),
        "incomplete_handshakes": len(incomplete),
        "unanswered_syn_requests": len(unanswered),
        "handshake_attempts": handshake_attempts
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

