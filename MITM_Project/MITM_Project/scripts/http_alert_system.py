from datetime import datetime
from pathlib import Path

from scapy.all import sniff, IP, TCP, Raw

from network_config import get_network_info


HTTP_PORT = 8000


LOG_FILE = (
    Path(__file__).resolve().parents[1]
    / "test_files"
    / "alerts.log"
)


def process_packet(packet):

    if IP not in packet or TCP not in packet or Raw not in packet:
        return

    ip = packet[IP]
    tcp = packet[TCP]

    # Only inspect requests travelling to our HTTP lab server.
    if tcp.dport != HTTP_PORT:
        return

    payload = bytes(packet[Raw].load)

    # Detect the beginning of an HTTP POST request.
    if not payload.startswith(b"POST "):
        return

    try:
        request_line = payload.split(b"\r\n", 1)[0]
        path = request_line.decode(
            "ascii",
            errors="replace"
        ).split(" ")[1]
    except (IndexError, UnicodeDecodeError):
        path = "unknown"

    timestamp = datetime.now().astimezone().isoformat(
        timespec="seconds"
    )

    message = (
        f"HTTP WARNING"
        f" | Time: {timestamp}"
        f" | Source: {ip.src}:{tcp.sport}"
        f" | Destination: {ip.dst}:{tcp.dport}"
        f" | Method: POST"
        f" | Path: {path}"
        f" | Event: Unencrypted HTTP POST detected; "
        f"request body was not inspected or stored."
    )

    print("\n[SECURITY ALERT]")
    print(message)

    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

    with LOG_FILE.open("a", encoding="utf-8") as file:
        file.write(message + "\n")


def main():

    info = get_network_info()

    interface = info["interface"]

    print("=" * 45)
    print("HTTP ALERT MONITOR")
    print("=" * 45)
    print("Kali IP:", info["kali_ip"])
    print("Interface:", interface)
    print("Monitoring TCP destination port:", HTTP_PORT)
    print("HTTP POST requests only.")
    print("Request bodies are not inspected or stored.")
    print("Press Ctrl+C to stop.")
    print("=" * 45)

    sniff(
        iface=interface,
        filter=f"tcp dst port {HTTP_PORT}",
        prn=process_packet,
        store=False,
        promisc=False
    )


if __name__ == "__main__":
    main()
