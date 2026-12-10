
import subprocess

# Location of the TShark executable
TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"


def check_tshark():
    """Check whether Python can communicate with TShark."""

    try:
        result = subprocess.run(
            [TSHARK_PATH, "-v"],
            capture_output=True,
            text=True,
            check=True
        )

        print("Successfully connected to TShark!")
        print(result.stdout.splitlines()[0])

    except FileNotFoundError:
        print("TShark executable could not be found.")

    except subprocess.CalledProcessError as error:
        print("TShark returned an error:")
        print(error.stderr)


if __name__ == "__main__":
    check_tshark()
