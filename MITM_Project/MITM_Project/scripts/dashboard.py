
from pathlib import Path
from datetime import datetime
import hashlib
import json

from flask import Flask, jsonify, render_template_string, make_response
from network_config import get_network_info


# =====================================================
# SECURELAB CONFIGURATION
# =====================================================

PROJECT_DIR = Path(__file__).resolve().parents[1]
TEST_DIR = PROJECT_DIR / "test_files"

HTTP_LOG = TEST_DIR / "alerts.log"
HTTPS_LOG = TEST_DIR / "https_alerts.log"

CERT_DIR = TEST_DIR / "certs"
CERT_FILE = CERT_DIR / "server.crt"
KEY_FILE = CERT_DIR / "server.key"

HOST = "0.0.0.0"
PORT = 5000

app = Flask(__name__)


# =====================================================
# LOG PARSING
# =====================================================

def parse_log_line(line, category):
    fields = {}
    parts = line.strip().split(" | ")

    if not parts:
        return None

    event_name = parts[0]

    for part in parts[1:]:
        if ": " in part:
            key, value = part.split(": ", 1)
            fields[key.strip()] = value.strip()

    return {
        "id": hashlib.sha256(
            line.strip().encode("utf-8")
        ).hexdigest(),
        "category": category,
        "event": event_name,
        "time": fields.get("Time", ""),
        "source": fields.get("Source", "Unknown"),
        "destination": fields.get("Destination", "Unknown"),
        "method": fields.get("Method", ""),
        "path": fields.get("Path", ""),
        "message": fields.get("Event", line.strip())
    }


def read_events(log_file, category):
    events = []

    if not log_file.exists():
        return events

    try:
        with log_file.open("r", encoding="utf-8") as file:
            for line in file:
                if not line.strip():
                    continue

                event = parse_log_line(line, category)

                if event:
                    events.append(event)

    except OSError as error:
        app.logger.error(
            "Could not read %s: %s",
            log_file,
            error
        )

    return events


def collect_events():
    http_events = read_events(HTTP_LOG, "HTTP")
    https_events = read_events(HTTPS_LOG, "HTTPS")

    all_events = http_events + https_events

    all_events.sort(
        key=lambda event: event["time"],
        reverse=True
    )

    return http_events, https_events, all_events


# =====================================================
# DASHBOARD ROUTES
# =====================================================

@app.route("/")
def index():
    info = get_network_info()

    response = make_response(
        render_template_string(
            DASHBOARD_HTML,
            kali_ip=info["kali_ip"],
            interface=info["interface"],
            port=PORT
        )
    )

    response.headers["Cache-Control"] = "no-store"

    return response


@app.route("/api/alerts")
def get_alerts():
    http_events, https_events, all_events = collect_events()

    response = jsonify({
        "http_count": len(http_events),
        "https_count": len(https_events),
        "total_count": len(all_events),
        "events": all_events[:100]
    })

    response.headers["Cache-Control"] = "no-store"

    return response


@app.route("/health")
def health():
    return jsonify({
        "status": "online",
        "application": "SecureLab Dashboard",
        "time": datetime.now().astimezone().isoformat()
    })


# =====================================================
# DASHBOARD HTML
# =====================================================

DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">

<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>SecureLab Security Dashboard</title>

<style>

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    padding: 25px;
    background: #0b1120;
    color: #e5e7eb;
    font-family: Arial, sans-serif;
}

.container {
    max-width: 1250px;
    margin: auto;
}

h1 {
    margin-bottom: 5px;
}

.subtitle {
    color: #94a3b8;
    margin-top: 0;
}

.network {
    margin: 25px 0;
    padding: 18px;
    background: #111827;
    border: 1px solid #263449;
    border-radius: 10px;
    line-height: 1.9;
}

.cards {
    display: grid;
    grid-template-columns: repeat(
        auto-fit,
        minmax(210px, 1fr)
    );
    gap: 18px;
    margin-bottom: 30px;
}

.card {
    background: #111827;
    border: 1px solid #263449;
    border-radius: 12px;
    padding: 22px;
}

.card h3 {
    margin-top: 0;
    color: #94a3b8;
    font-size: 14px;
}

.number {
    font-size: 35px;
    font-weight: bold;
}

.http {
    color: #f87171;
}

.https {
    color: #4ade80;
}

.total {
    color: #60a5fa;
}

.table-wrap {
    overflow-x: auto;
    background: #111827;
    border: 1px solid #263449;
    border-radius: 12px;
}

table {
    width: 100%;
    border-collapse: collapse;
    min-width: 850px;
}

th, td {
    padding: 15px;
    text-align: left;
    border-bottom: 1px solid #263449;
    font-size: 13px;
}

th {
    color: #94a3b8;
    background: #172033;
}

.badge {
    padding: 5px 9px;
    border-radius: 6px;
    font-weight: bold;
}

.badge-http {
    color: #fecaca;
    background: #451a1a;
}

.badge-https {
    color: #bbf7d0;
    background: #123524;
}

.muted {
    color: #94a3b8;
}

.notification-panel {
    position: fixed;
    right: 20px;
    bottom: 20px;
    z-index: 9999;
    background: #172033;
    border: 1px solid #334155;
    border-radius: 12px;
    padding: 15px;
    width: min(340px, calc(100vw - 40px));
    box-shadow: 0 10px 35px rgba(0,0,0,.4);
}

.notification-panel h3 {
    margin: 0 0 8px;
    font-size: 16px;
}

.notification-panel p {
    color: #94a3b8;
    font-size: 12px;
    line-height: 1.5;
}

.notification-button {
    width: 100%;
    padding: 12px;
    border: 0;
    border-radius: 8px;
    background: #2563eb;
    color: white;
    font-weight: bold;
    cursor: pointer;
}

.notification-button:hover {
    background: #1d4ed8;
}

.notification-button:disabled {
    opacity: .65;
    cursor: default;
}

.status {
    margin-top: 9px;
    font-size: 12px;
    color: #94a3b8;
}

.online {
    color: #4ade80;
}

.offline {
    color: #f87171;
}

@media (max-width: 600px) {
    body {
        padding: 12px;
    }

    .notification-panel {
        right: 10px;
        bottom: 10px;
    }
}

</style>
</head>

<body>

<div class="container">

    <h1>SecureLab Security Dashboard</h1>

    <p class="subtitle">
        HTTP and HTTPS network monitoring
    </p>

    <section class="network">

        <strong>Current Kali IP:</strong>
        {{ kali_ip }}

        <br>

        <strong>Network interface:</strong>
        {{ interface }}

        <br>

        <strong>Dashboard port:</strong>
        {{ port }}

        <br>

        <strong>Dashboard protocol:</strong>
        HTTPS

        <br>

        <strong>Live refresh:</strong>
        Every 2 seconds

        <br>

        <strong>Monitoring:</strong>
        <span class="online">Active</span>

    </section>

    <section class="cards">

        <div class="card">
            <h3>HTTP Warnings</h3>
            <div class="number http" id="httpCount">0</div>
        </div>

        <div class="card">
            <h3>HTTPS TLS Events</h3>
            <div class="number https" id="httpsCount">0</div>
        </div>

        <div class="card">
            <h3>Total Events</h3>
            <div class="number total" id="totalCount">0</div>
        </div>

    </section>

    <h2>Recent Security Events</h2>

    <div class="table-wrap">

        <table>

            <thead>
                <tr>
                    <th>Type</th>
                    <th>Time</th>
                    <th>Source</th>
                    <th>Destination</th>
                    <th>Method</th>
                    <th>Path</th>
                    <th>Event</th>
                </tr>
            </thead>

            <tbody id="eventsBody">

                <tr>
                    <td colspan="7" class="muted">
                        Waiting for monitoring events...
                    </td>
                </tr>

            </tbody>

        </table>

    </div>

</div>


<!-- =========================================
     BROWSER NOTIFICATION PANEL
========================================== -->

<div class="notification-panel">

    <h3>Desktop Notifications</h3>

    <p>
        Enable browser notifications to receive
        new HTTP and HTTPS security events.
    </p>

    <button
        class="notification-button"
        id="enableNotifications">

        Enable Browser Notifications

    </button>

    <div class="status" id="notificationStatus">
        Notifications not enabled
    </div>

</div>


<!-- =========================================
     LIVE DASHBOARD AND NOTIFICATION ENGINE
========================================== -->

<script>

const API = "/api/alerts";

const httpCount = document.getElementById("httpCount");
const httpsCount = document.getElementById("httpsCount");
const totalCount = document.getElementById("totalCount");
const eventsBody = document.getElementById("eventsBody");

const enableButton =
    document.getElementById("enableNotifications");

const notificationStatus =
    document.getElementById("notificationStatus");

let initialized = false;

let seenEvents = new Set();

let notificationPermission = (
    "Notification" in window
        ? Notification.permission
        : "unsupported"
);


// -----------------------------------------
// EVENT IDENTIFIER
// -----------------------------------------

function fingerprint(event) {

    return event.id || [
        event.category,
        event.time,
        event.source,
        event.destination,
        event.method,
        event.path,
        event.message
    ].join("|");

}


// -----------------------------------------
// NOTIFICATION STATUS
// -----------------------------------------

function updateNotificationStatus() {

    if (notificationPermission === "granted") {

        notificationStatus.textContent =
            "Browser notifications enabled";

        notificationStatus.className =
            "status online";

        enableButton.textContent =
            "Notifications Enabled";

        enableButton.disabled = true;

    } else if (notificationPermission === "denied") {

        notificationStatus.textContent =
            "Blocked. Enable notifications in browser settings.";

        notificationStatus.className =
            "status offline";

    } else if (notificationPermission === "unsupported") {

        notificationStatus.textContent =
            "Browser notifications are unsupported.";

        notificationStatus.className =
            "status offline";

        enableButton.disabled = true;

    } else {

        notificationStatus.textContent =
            "Permission required";

        notificationStatus.className =
            "status";

    }

}


// -----------------------------------------
// ENABLE NOTIFICATIONS
// -----------------------------------------

enableButton.addEventListener("click", async () => {

    if (!("Notification" in window)) {

        alert("This browser does not support notifications.");

        return;

    }

    try {

        notificationPermission =
            await Notification.requestPermission();

        updateNotificationStatus();

        if (notificationPermission === "granted") {

            new Notification(
                "SecureLab Notifications Enabled",
                {
                    body:
                        "You will receive new lab security events.",
                    tag: "securelab-enabled"
                }
            );

        }

    } catch (error) {

        console.error(
            "Notification permission error:",
            error
        );

        notificationStatus.textContent =
            "Could not enable notifications.";

    }

});


// -----------------------------------------
// SHOW NEW EVENT NOTIFICATION
// -----------------------------------------

function showNotification(event) {

    if (
        !("Notification" in window) ||
        Notification.permission !== "granted"
    ) {
        return;
    }

    const isHTTP =
        event.category === "HTTP";

    const title = isHTTP
        ? "SECURITY WARNING - HTTP"
        : "NETWORK EVENT - HTTPS";

    const body = [
        event.message || "New network event",
        "Source: " + (event.source || "Unknown"),
        "Destination: " + (event.destination || "Unknown")
    ].join("\\n");

    try {

        const notification = new Notification(
            title,
            {
                body: body,
                tag: fingerprint(event),
                renotify: false,
                icon: "/static/securelab-icon.png"
            }
        );

        notification.onclick = () => {

            window.focus();

            notification.close();

        };

    } catch (error) {

        console.error(
            "Notification display failed:",
            error
        );

    }

}


// -----------------------------------------
// DASHBOARD TABLE
// -----------------------------------------

function renderEvents(events) {

    eventsBody.replaceChildren();

    if (!events.length) {

        const row = document.createElement("tr");

        const cell = document.createElement("td");

        cell.colSpan = 7;

        cell.className = "muted";

        cell.textContent = "No events detected yet.";

        row.appendChild(cell);

        eventsBody.appendChild(row);

        return;

    }

    for (const event of events) {

        const row = document.createElement("tr");

        const values = [
            event.category,
            event.time,
            event.source,
            event.destination,
            event.method,
            event.path,
            event.message
        ];

        values.forEach((value, index) => {

            const cell = document.createElement("td");

            if (index === 0) {

                const badge = document.createElement("span");

                badge.className =
                    event.category === "HTTP"
                        ? "badge badge-http"
                        : "badge badge-https";

                badge.textContent = event.category;

                cell.appendChild(badge);

            } else {

                cell.textContent = value || "-";

            }

            row.appendChild(cell);

        });

        eventsBody.appendChild(row);

    }

}


// -----------------------------------------
// POLL DASHBOARD API
// -----------------------------------------

async function updateDashboard() {

    try {

        const response = await fetch(API, {
            cache: "no-store"
        });

        if (!response.ok) {

            throw new Error(
                "Dashboard API returned " + response.status
            );

        }

        const data = await response.json();

        const events = Array.isArray(data.events)
            ? data.events
            : [];

        httpCount.textContent =
            data.http_count ?? 0;

        httpsCount.textContent =
            data.https_count ?? 0;

        totalCount.textContent =
            data.total_count ?? 0;

        renderEvents(events);


        // First API response establishes the baseline.
        // Old events do not generate notifications.

        if (!initialized) {

            events.forEach(event => {

                seenEvents.add(fingerprint(event));

            });

            initialized = true;

            console.log(
                "Notification baseline established."
            );

            return;

        }


        // Process oldest event first.

        for (const event of [...events].reverse()) {

            const id = fingerprint(event);

            if (seenEvents.has(id)) {

                continue;

            }

            seenEvents.add(id);

            showNotification(event);

            console.log(
                "New security event:",
                event
            );

        }


        // Keep memory usage bounded.

        if (seenEvents.size > 500) {

            seenEvents = new Set(
                [...seenEvents].slice(-500)
            );

        }

    } catch (error) {

        console.error(
            "Dashboard update failed:",
            error
        );

        notificationStatus.textContent =
            "Dashboard connection error";

        notificationStatus.className =
            "status offline";

    }

}


// -----------------------------------------
// START DASHBOARD
// -----------------------------------------

updateNotificationStatus();

updateDashboard();

setInterval(updateDashboard, 2000);

</script>

</body>
</html>
"""


# =====================================================
# START APPLICATION
# =====================================================

if __name__ == "__main__":

    info = get_network_info()

    print("=" * 50)
    print("SECURELAB SECURITY DASHBOARD")
    print("=" * 50)

    print("Kali IP:", info["kali_ip"])
    print("Interface:", info["interface"])

    print(
        f"Dashboard URL: https://{info['kali_ip']}:{PORT}"
    )

    print("HTTP log:", HTTP_LOG)
    print("HTTPS log:", HTTPS_LOG)

    print("Browser notifications: Enabled")
    print("Live dashboard refresh: 2 seconds")

    print("=" * 50)

    if not CERT_FILE.is_file():
        raise FileNotFoundError(
            f"Certificate not found: {CERT_FILE}"
        )

    if not KEY_FILE.is_file():
        raise FileNotFoundError(
            f"Private key not found: {KEY_FILE}"
        )

    app.run(
        host=HOST,
        port=PORT,
        debug=False,
        use_reloader=False,
        ssl_context=(
            str(CERT_FILE),
            str(KEY_FILE)
        )
    )
