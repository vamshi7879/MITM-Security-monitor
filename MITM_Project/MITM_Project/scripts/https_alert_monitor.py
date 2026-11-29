from datetime import datetime
from pathlib import Path

from scapy.all import sniff, IP, TCP, Raw

from network_config import get_network_info


HTTPS_PORT = 8443


LOG_FILE = (
    Path(__file__).resolve().parents[1]
    / "test_files"
    / "https_alerts.log"
)


def process_packet(packet):

    if IP not in packet or TCP not in packet or Raw not in packet:
        return

    ip = packet[IP]
    tcp = packet[TCP]

    payload = bytes(packet[Raw].load)

    # TLS handshake record:
    # Content type 0x16, followed by a TLS version prefix 0x03.
    if len(payload) < 3:
        return

    if payload[0] != 0x16 or payload[1] != 0x03:
        return

    timestamp = datetime.now().astimezone().isoformat(
        timespec="seconds"
    )

    message = (
        f"HTTPS TLS DETECTED"
        f" | Time: {timestamp}"
        f" | Source: {ip.src}:{tcp.sport}"
        f" | Destination: {ip.dst}:{tcp.dport}"
        f" | Event: TLS handshake record observed on lab port {HTTPS_PORT}"
    )

    print("\n[HTTPS EVENT]")
    print(message)

    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

    with LOG_FILE.open("a", encoding="utf-8") as file:
        file.write(message + "\n")


def main():

    info = get_network_info()

    interface = info["interface"]

    print("=" * 45)
    print("HTTPS TLS ALERT MONITOR")
    print("=" * 45)
    print("Kali IP:", info["kali_ip"])
    print("Interface:", interface)
    print("Monitoring TCP port:", HTTPS_PORT)
    print("TLS metadata only.")
    print("Traffic is not decrypted.")
    print("Press Ctrl+C to stop.")
    print("=" * 45)

    sniff(
        iface=interface,
        filter=f"tcp port {HTTPS_PORT}",
        prn=process_packet,
        store=False,
        promisc=False
    )


if __name__ == "__main__":
    main()
