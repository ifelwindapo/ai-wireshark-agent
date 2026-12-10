
import subprocess

# Location of TShark
TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"


def check_tshark():
    """Check whether Python can communicate with TShark."""

    result = subprocess.run(
        [TSHARK_PATH, "-v"],
        capture_output=True,
        text=True
    )

    print("Connected to:", result.stdout.splitlines()[0])


def list_network_interfaces():
    """Retrieve available network interfaces from TShark."""

    result = subprocess.run(
        [TSHARK_PATH, "-D"],
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        print("Error retrieving network interfaces.")
        print(result.stderr)
        return

    interfaces = result.stdout.strip().splitlines()

    print("\nAvailable Network Interfaces:")

    for interface in interfaces:
        print(interface)


if __name__ == "__main__":
    check_tshark()
    list_network_interfaces()
