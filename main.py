
import subprocess
import csv
import io
from pathlib import Path

# Location of TShark
TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"


def check_tshark():
    """Check communication with TShark."""

    result = subprocess.run(
        [TSHARK_PATH, "-v"],
        capture_output=True,
        text=True,
        check=True
    )

    print("Connected to:", result.stdout.splitlines()[0])


def list_network_interfaces():
    """Retrieve available network interfaces."""

    result = subprocess.run(
        [TSHARK_PATH, "-D"],
        capture_output=True,
        text=True,
        check=True
    )

    return result.stdout.strip().splitlines()


def read_packet_capture(capture_path, limit=10):
    """Extract structured packet information from a capture."""

    capture_path = Path(capture_path)

    if not capture_path.is_file():
        raise FileNotFoundError(
            f"Capture file not found: {capture_path}"
        )

    command = [
        TSHARK_PATH,
        "-r", str(capture_path),
        "-c", str(limit),
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d",
        "-e", "frame.number",
        "-e", "frame.time",
        "-e", "ip.src",
        "-e", "ipv6.src",
        "-e", "ip.dst",
        "-e", "ipv6.dst",
        "-e", "frame.protocols",
        "-e", "frame.len"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr)

    packets = list(csv.DictReader(io.StringIO(result.stdout)))

    return packets


if __name__ == "__main__":

    check_tshark()

    capture_file = "data/captures/dns.cap"

    packets = read_packet_capture(capture_file)

    print(f"\nPackets extracted: {len(packets)}")

    for packet in packets:
        print(packet)
