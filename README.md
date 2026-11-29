# 🛡️ MITM Security Monitor
### Passive Network Monitoring · HTTP Security Detection · Real-Time Alerts

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.14-blue?logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/Platform-Kali%20Linux-557C94?logo=kalilinux&logoColor=white" />
  <img src="https://img.shields.io/badge/Client-Windows-0078D6?logo=windows&logoColor=white" />
  <img src="https://img.shields.io/badge/Network-Scapy-orange" />
  <img src="https://img.shields.io/badge/Dashboard-Flask-black?logo=flask" />
  <img src="https://img.shields.io/badge/Monitoring-Passive-success" />
  <img src="https://img.shields.io/badge/Status-Educational%20Prototype-yellow" />
</p>

<p align="center">
  <b>An educational network security monitoring system that detects unencrypted HTTP activity, observes TLS handshake metadata, and presents security events through a live dashboard and desktop notifications.</b>
</p>

---

## 📌 Table of Contents

- [🌐 Project Overview](#-project-overview)
- [🎯 Project Objectives](#-project-objectives)
- [✨ Features](#-features)
- [🏗️ System Architecture](#️-system-architecture)
- [🧰 Technology Stack](#-technology-stack)
- [🖥️ Lab Environment](#️-lab-environment)
- [📁 Project Structure](#-project-structure)
- [⚙️ Installation](#️-installation)
- [🌐 Network Configuration](#-network-configuration)
- [🚀 Running the Project](#-running-the-project)
- [🧪 Testing and Demonstration](#-testing-and-demonstration)
- [📊 Dashboard and API](#-dashboard-and-api)
- [🔔 Notification System](#-notification-system)
- [🔍 Understanding HTTP and HTTPS](#-understanding-http-and-https)
- [🛠️ Troubleshooting](#️-troubleshooting)
- [🔐 Security and Privacy](#-security-and-privacy)
- [📸 Screenshots](#-screenshots)
- [🗺️ Future Improvements](#️-future-improvements)
- [🤝 Contributing](#-contributing)
- [📄 License](#-license)
- [⚠️ Disclaimer](#️-disclaimer)

---

## 🌐 Project Overview

**MITM Security Monitor** is a Python-based educational cybersecurity project designed to demonstrate the security risks associated with unencrypted HTTP communication and the importance of HTTPS encryption.

The project uses Kali Linux as the monitoring system and a Windows computer as the client device.

It monitors authorized laboratory network traffic, detects HTTP POST requests directed to the test server, observes TLS handshake records, and generates security events.

These events are recorded in log files and displayed through a Flask-based web dashboard.

The project also includes a Windows desktop notification agent intended to notify the client when new security events are detected.

### 💡 Real-World Scenario

Imagine connecting to public Wi-Fi at a coffee shop.

If an application communicates through unencrypted HTTP, network observers may be able to read information transmitted in those requests.

This project demonstrates the risk using fictional test data in an isolated, authorized environment.

It also demonstrates how HTTPS protects application data through encryption.

---

## 🎯 Project Objectives

1. Understand how HTTP and HTTPS communication differ.
2. Learn the fundamentals of passive packet monitoring.
3. Detect unencrypted HTTP POST requests.
4. Identify TLS handshake activity through packet metadata.
5. Generate security warnings automatically.
6. Display detected events through a web dashboard.
7. Demonstrate desktop and browser notification workflows.
8. Understand the importance of secure communication protocols.

---

## ✨ Features

| Feature | Description |
|---|---|
| 🌐 HTTP Monitoring | Detects HTTP POST requests directed to the authorized lab server. |
| 🔒 HTTPS Monitoring | Observes TLS handshake metadata on the test HTTPS port. |
| 🚨 Security Alerts | Generates warnings for detected HTTP POST activity. |
| 📊 Live Dashboard | Displays HTTP and HTTPS event information. |
| 📝 Event Logging | Stores security events in separate log files. |
| 🖥️ Windows Notifications | Includes a Windows desktop notification agent. |
| 🔔 Browser Notifications | Supports browser notifications when enabled and configured. |
| 🔄 Network Configuration | Uses network configuration helpers to identify the Kali network interface and address. |
| 🔍 Packet Analysis | Uses Scapy for packet-level metadata analysis. |
| 🛡️ Privacy Protection | Does not intentionally collect or store HTTP request bodies or decrypt HTTPS traffic. |

---

## 🏗️ System Architecture

The project uses a two-device laboratory environment.

```mermaid
flowchart TD
    A["🖥️ Windows Client"] --> B["Authorized Lab Network"]
    B --> C["🐉 Kali Linux Monitor"]

    C --> D["HTTP Monitor"]
    C --> E["HTTPS TLS Monitor"]

    D --> F["HTTP Event Log"]
    E --> G["HTTPS Event Log"]

    F --> H["Flask Dashboard"]
    G --> H

    H --> I["📊 Live Web Dashboard"]
    H --> J["🔔 Browser Notifications"]
    H --> K["🪟 Windows Notification Agent"]
```

### Event Processing Workflow

1. The Windows device communicates with an authorized Kali test server.
2. Scapy observes matching network packets.
3. The HTTP monitor detects qualifying POST requests.
4. The HTTPS monitor identifies TLS handshake records.
5. Events are written to their respective log files.
6. Flask reads the logs and exposes event information through an API.
7. The dashboard displays the collected events.
8. The Windows notification agent can periodically check the dashboard API for new events.

---

## 🧰 Technology Stack

| Technology | Purpose |
|---|---|
| 🐉 Kali Linux | Monitoring environment |
| 🪟 Windows 10/11 | Client and notification environment |
| 🐍 Python | Main programming language |
| 📦 Scapy | Packet capture and analysis |
| 🌶️ Flask | Dashboard and API |
| 🔌 Socket | Network communication |
| 🔬 Wireshark | Packet inspection and verification |
| 🔐 TLS/SSL | Encrypted test communication |
| 🔔 Winotify | Windows native desktop notifications |
| 🌐 Google Chrome | Browser dashboard and notifications |
| 📦 VirtualBox | Virtualization and laboratory setup |

---

## 🖥️ Lab Environment

### Hardware and Software

| Component | Configuration |
|---|---|
| Monitoring machine | Kali Linux |
| Client machine | Windows |
| Virtualization | Oracle VirtualBox |
| Network | Authorized local Wi-Fi/lab network |
| HTTP test port | `8000` |
| HTTPS test port | `8443` |
| Dashboard port | `5000` |
| Dashboard API | `/api/alerts` |

### Network Communication

The following diagram illustrates the laboratory communication:

```text
             AUTHORIZED LAB NETWORK
                       |
          +------------+------------+
          |                         |
    KALI LINUX                 WINDOWS
    Monitoring                 Client
          |                         |
    HTTP Server <-------------- HTTP Test
    Port 8000
          |
    HTTPS Server <------------- HTTPS Test
    Port 8443
          |
    Flask Dashboard
    Port 5000
          |
    Event Monitoring
          |
    Windows Notification Agent
```

**Important:** IP addresses are assigned dynamically and may change when switching Wi-Fi networks. Use the current Kali IP address rather than hardcoding an old address.

---

## 📁 Project Structure

Recommended repository organization:

```text
mitm-security-monitor/
│
├── README.md
├── LICENSE
├── .gitignore
├── requirements.txt
│
├── scripts/
│   ├── network_config.py
│   ├── http_server.py
│   ├── https_server.py
│   ├── http_alert_system.py
│   ├── https_alert_monitor.py
│   ├── dashboard.py
│   └── lab_page.py
│
├── windows/
│   ├── windows_notifier.py
│   └── requirements.txt
│
├── test_files/
│   ├── alerts.log
│   ├── https_alerts.log
│   └── certs/

```

*Note: The `windows/` directory is the recommended location for the Windows agent when organizing the repository. Adjust paths if your local files use a different layout.*

---

## ⚙️ Installation

### 1. Install Kali Linux

Install Kali Linux using VirtualBox or a dedicated machine.

Update the package lists:

```bash
sudo apt update
sudo apt upgrade -y
```

Install Python, pip, virtual environment support and Wireshark:

```bash
sudo apt install python3 python3-pip python3-venv wireshark -y
```

Verify Python:

```bash
python3 --version
```

### 2. Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/mitm-security-monitor.git
```

Enter the project directory:

```bash
cd mitm-security-monitor
```

### 3. Create a Python Virtual Environment

```bash
python3 -m venv venv
```

Activate it:

```bash
source venv/bin/activate
```

### 4. Install Dependencies

```bash
python -m pip install --upgrade pip
```

Install the main dependencies:

```bash
python -m pip install scapy flask cryptography
```

For the Windows notification agent, install its dependencies separately on Windows:

```powershell
py -m pip install requests winotify
```

### 5. Verify Dependencies

On Kali:

```bash
python -c "import scapy.all, flask; print('Dependencies ready')"
```

On Windows:

```powershell
py -c "import requests, winotify; print('Windows notification dependencies ready')"
```

---

## 🌐 Network Configuration

### Step 1: Identify the Kali IP Address

On Kali:

```bash
hostname -I
```

Identify the active network interface:

```bash
ip -br addr
```

Check the route to the Windows client:

```bash
ip route
```

### Step 2: Identify the Windows IP Address

On Windows PowerShell:

```powershell
ipconfig
```

Find the IPv4 address of the connected Wi-Fi adapter.

### Step 3: Verify Connectivity

From Kali:

```bash
ping WINDOWS_IP
```

From Windows:

```powershell
ping KALI_IP
```

Replace the placeholders with the current laboratory IP addresses.

### Step 4: Verify the Dashboard Port

On Kali:

```bash
ss -lntp | grep 5000
```

The dashboard should be listening on the configured port.

---

## 🚀 Running the Project

Open separate terminal windows on Kali Linux.

Activate the virtual environment in terminals running Python application components.

### Terminal 1 — HTTP Test Server

```bash
source ~/MITM_Project/venv/bin/activate
cd ~/MITM_Project/scripts
python http_server.py
```

The HTTP test server listens on port `8000`.

### Terminal 2 — HTTPS Test Server

```bash
source ~/MITM_Project/venv/bin/activate
cd ~/MITM_Project/scripts
python https_server.py
```

The HTTPS test server listens on port `8443`.

A valid certificate configuration is required.

### Terminal 3 — HTTP Alert Monitor

```bash
source ~/MITM_Project/venv/bin/activate
cd ~/MITM_Project/scripts
sudo "$VIRTUAL_ENV/bin/python" http_alert_system.py
```

This monitor detects matching HTTP POST requests directed to the configured test server.

### Terminal 4 — HTTPS TLS Monitor

```bash
source ~/MITM_Project/venv/bin/activate
cd ~/MITM_Project/scripts
sudo "$VIRTUAL_ENV/bin/python" https_alert_monitor.py
```

This monitor observes TLS handshake records on the configured laboratory port.

### Terminal 5 — Web Dashboard

```bash
source ~/MITM_Project/venv/bin/activate
cd ~/MITM_Project/scripts
python dashboard.py
```

Open the dashboard in a browser:

```text
http://KALI_IP:5000
```

Replace `KALI_IP` with the current Kali address.

### Stop a Running Service

Press:

```text
CTRL + C
```

in the relevant terminal.

---

## 🧪 Testing and Demonstration

### HTTP Security Test

1. Start the HTTP server on Kali.
2. Open the test page from the Windows client.
3. Use fictional test credentials only.
4. Submit the dummy login form.
5. Observe the HTTP monitor terminal.
6. Check the dashboard for a new HTTP warning.

Test URL:

```text
http://KALI_IP:8000
```

Expected event:

```text
HTTP WARNING

Method: POST
Path: /login

Event:
Unencrypted HTTP POST detected;
request body was not inspected or stored.
```

### HTTPS Security Test

1. Start the HTTPS test server.
2. Open the HTTPS test URL from Windows.
3. Complete the certificate trust setup for the isolated lab.
4. Generate a test TLS connection.
5. Observe the HTTPS monitor.
6. Check the dashboard for TLS metadata events.

Test URL:

```text
https://KALI_IP:8443
```

Expected event:

```text
HTTPS TLS DETECTED

Event:
TLS handshake record observed
on the configured lab port.
```

TLS detection does not mean HTTPS has been decrypted or compromised.

---

## 📊 Dashboard and API

The project uses Flask to present collected network security events.

### Dashboard

```text
http://KALI_IP:5000
```

### API Endpoint

```text
http://KALI_IP:5000/api/alerts
```

### Local API Test

On Kali:

```bash
curl http://127.0.0.1:5000/api/alerts
```

### Example API Response

```json
{
  "events": [
    {
      "category": "HTTP",
      "destination": "LAB_SERVER:8000",
      "event": "HTTP WARNING",
      "message": "Unencrypted HTTP POST detected; request body was not inspected or stored.",
      "method": "POST",
      "path": "/login",
      "source": "LAB_CLIENT",
      "time": "2026-11-29T15:20:56+05:30"
    }
  ],
  "http_count": 1,
  "https_count": 1,
  "total_count": 2
}
```

*The response above is illustrative, not a live API result.*

### Dashboard Capabilities

- Display HTTP warning counts.
- Display HTTPS TLS event counts.
- Display total detected events.
- Show source and destination addresses.
- Show event timestamps.
- Show HTTP methods and request paths where available.
- Refresh event information from the dashboard API.

---

## 🔔 Notification System

The project includes a Windows desktop notification component.

### Windows Installation

Install Python for Windows and install the dependencies:

```powershell
py -m pip install requests winotify
```

### Start the Notification Agent

```powershell
py windows_notifier.py
```

Configure the agent with the current Kali dashboard API address:

```text
http://KALI_IP:5000/api/alerts
```

The agent periodically checks the dashboard API for new events and can display Windows desktop toast notifications.

### Notification Workflow

```mermaid
flowchart TD
    A["New Security Event"] --> B["Kali Event Log"]
    B --> C["Flask Dashboard API"]
    C --> D["Windows Notification Agent"]
    D --> E["New Event Detection"]
    E --> F["Windows Desktop Toast"]
```

### Notification Notes

- The Windows agent must be running.
- The Kali dashboard must be reachable.
- Windows notifications must be enabled.
- Chrome is not required for the native Windows notification agent.
- Polling provides near-real-time detection, not guaranteed instantaneous push delivery.
- Browser notifications require browser permission and an appropriately configured secure origin.

---

## 🔍 Understanding HTTP and HTTPS

| Property | HTTP | HTTPS |
|---|---|---|
| Encryption | No transport encryption | TLS encryption |
| Default port | 80 | 443 |
| Data confidentiality | Not provided by HTTP itself | Provided by TLS when correctly configured |
| Packet monitoring | HTTP metadata may be visible | TLS metadata may be visible |
| Application data | May be readable | Encrypted in transit |
| Project demonstration | HTTP POST detection | TLS handshake observation |

### Why HTTPS Matters

HTTPS protects data exchanged between a client and server by using TLS.

It helps provide:

- 🔐 Confidentiality
- 🔏 Integrity
- 🛡️ Server authentication

This project demonstrates the difference between unencrypted HTTP communication and TLS-protected communication.

---

## 🛠️ Troubleshooting

| Problem | Possible Solution |
|---|---|
| Kali IP address changed | Run `hostname -I` and update the client configuration. |
| Windows cannot reach Kali | Check Wi-Fi connectivity, firewall rules and network isolation. |
| HTTP events not appearing | Verify the HTTP server and monitor port configuration. |
| HTTPS events not appearing | Check the HTTPS server, certificate and TLS monitor configuration. |
| Dashboard shows zero events | Check `alerts.log`, `https_alerts.log` and the API response. |
| Dashboard not opening | Check whether Flask is listening on port `5000`. |
| Scapy permission error | Run the monitor with appropriate packet-capture permissions. |
| Windows notifications missing | Check notification settings and confirm the agent is running. |
| Certificate warning | Configure a trusted laboratory certificate and verify its SAN. |

### Inspect HTTP Logs

```bash
cat ~/MITM_Project/test_files/alerts.log
```

### Inspect HTTPS Logs

```bash
cat ~/MITM_Project/test_files/https_alerts.log
```

### Monitor Logs Live

```bash
tail -f ~/MITM_Project/test_files/alerts.log
```

```bash
tail -f ~/MITM_Project/test_files/https_alerts.log
```

### Check Dashboard API

```bash
curl http://127.0.0.1:5000/api/alerts
```

---

## 🔐 Security and Privacy

This project is designed for authorized laboratory testing.

### Privacy Protections

- No intentional HTTP request-body collection.
- No credential extraction or storage.
- No HTTPS traffic decryption.
- No ARP spoofing or unauthorized traffic redirection.
- Security events contain network metadata rather than login contents.

### Important Configuration Practices

- Use fictional credentials for testing.
- Keep private keys outside the public repository.
- Never upload real network credentials.
- Do not publish private notification subscriptions.
- Use trusted TLS certificates wherever possible.
- Restrict access to the dashboard and API to authorized laboratory devices.
- Do not expose the development Flask server directly to the public internet.

---

## 📸 Screenshots

Add your actual project screenshots to the `screenshots/` folder.

### 1. Security Dashboard

![Security Dashboard](screenshots/dashboard.png)

### 2. HTTP Security Warning

![HTTP Alert](screenshots/http-alert.png)

### 3. Windows Desktop Notification

![Windows Notification](screenshots/windows-notification.png)

*Replace these image paths with actual screenshots before publishing.*

---

## 🗺️ Future Improvements

- [ ] Improved event deduplication.
- [ ] Secure HTTPS dashboard deployment.
- [ ] WebSocket-based live event delivery.
- [ ] Persistent Windows background service.
- [ ] Improved notification delivery reliability.
- [ ] Event severity classification.
- [ ] Searchable event history.
- [ ] Exportable security reports.
- [ ] Better network interface selection.
- [ ] Automated laboratory setup.
- [ ] Improved dashboard visualization.

---

## 🤝 Contributing

Contributions and suggestions are welcome.

1. Fork this repository.
2. Create a feature branch.
3. Make your changes.
4. Test your changes in an authorized lab.
5. Submit a pull request.

```bash
git checkout -b feature/your-feature
git add .
git commit -m "Add your feature"
git push origin feature/your-feature
```

---

## 📄 License

This project is intended to be distributed under the MIT License.

See the [LICENSE](LICENSE) file for details.

---

## ⚠️ Disclaimer

This project is developed strictly for educational purposes, cybersecurity awareness and authorized network security testing.

Only use it on networks and devices for which you have explicit permission.

The author is not responsible for misuse, unauthorized monitoring, privacy violations or damage caused by improper use of this software.

---

<p align="center">
  <b>🛡️ Learn Security. Understand Networks. Build Secure Systems.</b>
</p>

<p align="center">
  Made with ❤️ and Python.
</p>
