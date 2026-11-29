import re
import subprocess


def get_network_info():
    """
    Detect the current IPv4 address and interface used
    by Kali's default route.
    """

    try:
        result = subprocess.run(
            ["ip", "-4", "route", "get", "1.1.1.1"],
            capture_output=True,
            text=True,
            check=True
        )

        output = result.stdout

        ip_match = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)", output)
        interface_match = re.search(r"\bdev\s+(\S+)", output)

        if ip_match and interface_match:
            return {
                "kali_ip": ip_match.group(1),
                "interface": interface_match.group(1)
            }

    except (subprocess.CalledProcessError, FileNotFoundError):
        pass

    # Fallback: use the default IPv4 route.
    try:
        result = subprocess.run(
            ["ip", "-4", "route", "show", "default"],
            capture_output=True,
            text=True,
            check=True
        )

        output = result.stdout

        interface_match = re.search(r"\bdev\s+(\S+)", output)

        if interface_match:
            interface = interface_match.group(1)

            address_result = subprocess.run(
                ["ip", "-4", "-o", "addr", "show", "dev", interface],
                capture_output=True,
                text=True,
                check=True
            )

            address_match = re.search(
                r"\binet\s+(\d+\.\d+\.\d+\.\d+)",
                address_result.stdout
            )

            if address_match:
                return {
                    "kali_ip": address_match.group(1),
                    "interface": interface
                }

    except (subprocess.CalledProcessError, FileNotFoundError):
        pass

    raise RuntimeError(
        "Could not detect Kali's network IP. "
        "Check that Kali is connected to Wi-Fi or the hotspot."
    )


if __name__ == "__main__":
    info = get_network_info()

    print("NETWORK INFORMATION")
    print("-------------------")
    print("Kali IP:", info["kali_ip"])
    print("Interface:", info["interface"])
