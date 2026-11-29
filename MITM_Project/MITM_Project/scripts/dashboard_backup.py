
import json
import logging
import threading
import time
import hashlib
from pathlib import Path
from datetime import datetime, timezone

from flask import (
    Flask,
    jsonify,
    render_template_string,
    request,
    Response
)

from pywebpush import webpush, WebPushException

from network_config import get_network_info
import notification_config as config


# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)

lock = threading.RLock()

config.TEST_DIR.mkdir(parents=True, exist_ok=True)
config.PUSH_DIR.mkdir(parents=True, exist_ok=True)

if not config.SUBSCRIPTIONS_FILE.exists():
    config.SUBSCRIPTIONS_FILE.write_text(
        "{}",
        encoding="utf-8"
    )


# --------------------------------------------------
# SUBSCRIPTION STORAGE
# --------------------------------------------------

def load_subscriptions():
    with lock:
        try:
            return json.loads(
                config.SUBSCRIPTIONS_FILE.read_text(
                    encoding="utf-8"
                )
            )
        except (OSError, ValueError):
            return {}


def save_subscriptions(data):
    with lock:
        temporary = config.SUBSCRIPTIONS_FILE.with_suffix(".tmp")

        temporary.write_text(
            json.dumps(data, indent=2),
            encoding="utf-8"
        )

        temporary.replace(config.SUBSCRIPTIONS_FILE)

        config.SUBSCRIPTIONS_FILE.chmod(0o600)


# --------------------------------------------------
# EVENT PARSING
# --------------------------------------------------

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
                if line.strip():
                    event = parse_log_line(line, category)

                    if event:
                        events.append(event)

    except OSError:
        logging.exception("Unable to read %s", log_file)

    return events


# --------------------------------------------------
# PUSH NOTIFICATION DELIVERY
# --------------------------------------------------

def send_push_to_all(event):
    if not config.VAPID_PRIVATE_KEY.exists():
        logging.error("VAPID private key is missing")
        return

    subscriptions = load_subscriptions()

    if not subscriptions:
        logging.info("No browser subscriptions registered")
        return

    if not config.SUBSCRIPTIONS_FILE.exists():
        return

    title = (
        "HTTP Security Warning"
        if event["category"] == "HTTP"
        else "HTTPS TLS Information"
    )

    body = (
        f'{event["category"]}: '
        f'{event["source"]} -> {event["destination"]}\n'
        f'{event["message"]}'
    )

    payload = {
        "title": title,
        "body": body,
        "category": event["category"],
        "time": event["time"],
        "url": "/"
    }

    updated = dict(subscriptions)

    for subscription_id, record in subscriptions.items():
        subscription = record.get("subscription", {})

        try:
            webpush(
                subscription_info=subscription,
                data=json.dumps(payload),
                vapid_private_key=str(config.VAPID_PRIVATE_KEY),
                vapid_claims={
                    "sub": config.VAPID_SUBJECT
                },
                ttl=60
            )

            logging.info(
                "Push accepted for role=%s",
                record.get("role", "unknown")
            )

        except WebPushException as error:
            status = getattr(
                getattr(error, "response", None),
                "status_code",
                None
            )

            logging.warning(
                "Push delivery failed for %s: %s",
                subscription_id,
                error
            )

            # Expired or invalid subscriptions should be removed.
            if status in (404, 410):
                updated.pop(subscription_id, None)

        except Exception:
            logging.exception(
                "Unexpected push error for %s",
                subscription_id
            )

    if updated != subscriptions:
        save_subscriptions(updated)


# --------------------------------------------------
# AUTOMATIC LOG WATCHER
# --------------------------------------------------

def notification_watcher():
    """
    Watches the existing monitor log files.
    Only newly appended complete lines create notifications.
    """

    files = {
        config.HTTP_LOG: "HTTP",
        config.HTTPS_LOG: "HTTPS"
    }

    offsets = {}
    identities = {}

    # Start at the end so old events are not replayed.
    for path in files:
        try:
            stat = path.stat()
            offsets[path] = stat.st_size
            identities[path] = (stat.st_dev, stat.st_ino)
        except FileNotFoundError:
            offsets[path] = 0
            identities[path] = None

    logging.info("Notification log watcher started")

    while True:
        for path, category in files.items():
            try:
                with path.open("r", encoding="utf-8") as file:
                    stat = path.stat()
                    identity = (stat.st_dev, stat.st_ino)

                    # Handle log rotation or replacement.
                    if identities[path] != identity:
                        identities[path] = identity
                        offsets[path] = 0

                    file.seek(offsets[path])

                    while True:
                        position = file.tell()
                        line = file.readline()

                        if not line:
                            break

                        # Wait for a complete newline-terminated event.
                        if not line.endswith("\n"):
                            file.seek(position)
                            break

                        event = parse_log_line(line, category)

                        if event:
                            logging.info(
                                "New %s event: %s",
                                category,
                                event["source"]
                            )

                            send_push_to_all(event)

                    offsets[path] = file.tell()

            except FileNotFoundError:
                pass

            except Exception:
                logging.exception(
                    "Notification watcher error for %s",
                    path
                )

        time.sleep(config.POLL_INTERVAL)


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

@app.route("/")
def index():
    info = get_network_info()

    return render_template_string(
        DASHBOARD_HTML,
        kali_ip=info["kali_ip"],
        interface=info["interface"],
        port=config.DASHBOARD_PORT
    )


# --------------------------------------------------
# ALERT API
# --------------------------------------------------

@app.route("/api/alerts")
def get_alerts():
    http_events = read_events(
        config.HTTP_LOG,
        "HTTP"
    )

    https_events = read_events(
        config.HTTPS_LOG,
        "HTTPS"
    )

    all_events = http_events + https_events

    all_events.sort(
        key=lambda event: event["time"],
        reverse=True
    )

    return jsonify({
        "http_count": len(http_events),
        "https_count": len(https_events),
        "total_count": len(all_events),
        "events": all_events[:100]
    })


# --------------------------------------------------
# VAPID PUBLIC KEY API
# --------------------------------------------------

@app.route("/api/vapid-public-key")
def get_public_key():
    try:
        public_key = config.VAPID_PUBLIC_KEY.read_text(
            encoding="utf-8"
        ).strip()

        return jsonify({
            "publicKey": public_key
        })

    except OSError:
        return jsonify({
            "error": "VAPID public key is missing"
        }), 500


# --------------------------------------------------
# REGISTER BROWSER SUBSCRIPTION
# --------------------------------------------------

@app.route("/api/subscribe", methods=["POST"])
def subscribe():
    data = request.get_json(silent=True) or {}

    role = data.get("role")
    code = data.get("code")
    subscription = data.get("subscription")

    if role not in ("admin", "client"):
        return jsonify({"error": "Invalid role"}), 400

    expected_code = (
        config.ADMIN_ENROLLMENT_CODE
        if role == "admin"
        else config.CLIENT_ENROLLMENT_CODE
    )

    if not code or code != expected_code:
        return jsonify({"error": "Invalid enrollment code"}), 403

    if not isinstance(subscription, dict):
        return jsonify({"error": "Invalid subscription"}), 400

    endpoint = subscription.get("endpoint")
    keys = subscription.get("keys")

    if (
        not isinstance(endpoint, str)
        or not endpoint.startswith("https://")
        or not isinstance(keys, dict)
        or not keys.get("p256dh")
        or not keys.get("auth")
    ):
        return jsonify({"error": "Incomplete push subscription"}), 400

    subscription_id = hashlib.sha256(
        endpoint.encode("utf-8")
    ).hexdigest()

    subscriptions = load_subscriptions()

    subscriptions[subscription_id] = {
        "role": role,
        "subscription": subscription,
        "updated": datetime.now(timezone.utc).isoformat()
    }

    save_subscriptions(subscriptions)

    logging.info("Browser subscribed: %s", role)

    return jsonify({
        "success": True,
        "message": f"{role} browser registered successfully"
    })


# --------------------------------------------------
# REMOVE BROWSER SUBSCRIPTION
# --------------------------------------------------

@app.route("/api/unsubscribe", methods=["POST"])
def unsubscribe():
    data = request.get_json(silent=True) or {}

    endpoint = data.get("endpoint")

    if not isinstance(endpoint, str):
        return jsonify({"error": "Invalid endpoint"}), 400

    subscription_id = hashlib.sha256(
        endpoint.encode("utf-8")
    ).hexdigest()

    subscriptions = load_subscriptions()

    subscriptions.pop(subscription_id, None)

    save_subscriptions(subscriptions)

    return jsonify({"success": True})


# --------------------------------------------------
# BROWSER SERVICE WORKER
# --------------------------------------------------

SERVICE_WORKER = r"""
self.addEventListener("install", event => {
    self.skipWaiting();
});

self.addEventListener("activate", event => {
    event.waitUntil(self.clients.claim());
});

self.addEventListener("push", event => {
    let data = {};

    try {
        data = event.data ? event.data.json() : {};
    } catch (error) {
        data = {
            title: "SecureLab Alert",
            body: "A new security event was detected."
        };
    }

    const title = data.title || "SecureLab Alert";

    const options = {
        body: data.body || "New security event",
        icon: "/icon.svg",
        badge: "/icon.svg",
        tag: data.category || "security-event",
        renotify: true,
        data: {
            url: data.url || "/"
        }
    };

    event.waitUntil(
        self.registration.showNotification(title, options)
    );
});

self.addEventListener("notificationclick", event => {
    event.notification.close();

    const target = new URL(
        event.notification.data.url || "/",
        self.location.origin
    ).href;

    event.waitUntil(
        self.clients.matchAll({
            type: "window",
            includeUncontrolled: true
        }).then(clientList => {
            for (const client of clientList) {
                if (client.url.startsWith(self.location.origin)) {
                    return client.focus();
                }
            }

            return self.clients.openWindow(target);
        })
    );
});
"""


@app.route("/service-worker.js")
def service_worker():
    response = Response(
        SERVICE_WORKER,
        mimetype="application/javascript"
    )

    response.headers["Service-Worker-Allowed"] = "/"
    response.headers["Cache-Control"] = "no-cache"

    return response


@app.route("/icon.svg")
def notification_icon():
    icon = """
    <svg xmlns="http://www.w3.org/2000/svg"
         viewBox="0 0 64 64">
      <rect width="64" height="64" rx="12" fill="#123524"/>
      <path d="M32 8 L53 17 V31
               C53 44 44 53 32 58
               C20 53 11 44 11 31 V17 Z"
            fill="#4ade80"/>
      <path d="M22 32 L29 39 L43 24"
            fill="none" stroke="#123524"
            stroke-width="5" stroke-linecap="round"/>
    </svg>
    """

    return Response(icon, mimetype="image/svg+xml")


# --------------------------------------------------
# DASHBOARD USER INTERFACE
# --------------------------------------------------

DASHBOARD_HTML = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">

<title>SecureLab Security Dashboard</title>

<style>
* { box-sizing: border-box; }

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

h1 { margin-bottom: 5px; }

.subtitle { color: #94a3b8; }

.panel, .card, .table-wrap {
    background: #111827;
    border: 1px solid #263449;
    border-radius: 12px;
}

.panel {
    padding: 20px;
    margin: 20px 0;
}

.cards {
    display: grid;
    grid-template-columns: repeat(
        auto-fit, minmax(190px, 1fr)
    );
    gap: 16px;
    margin-bottom: 25px;
}

.card { padding: 20px; }

.card h3 {
    color: #94a3b8;
    font-size: 14px;
}

.number {
    font-size: 34px;
    font-weight: bold;
}

.http { color: #f87171; }
.https { color: #4ade80; }
.total { color: #60a5fa; }

input, select, button {
    padding: 12px;
    border-radius: 7px;
    border: 1px solid #374151;
    margin: 5px 3px 5px 0;
}

input, select {
    background: #0b1120;
    color: white;
}

button {
    background: #2563eb;
    color: white;
    cursor: pointer;
}

button:hover { background: #1d4ed8; }

.status {
    color: #4ade80;
    margin-top: 12px;
}

.table-wrap { overflow-x: auto; }

table {
    width: 100%;
    border-collapse: collapse;
    min-width: 850px;
}

th, td {
    padding: 14px;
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

.muted { color: #94a3b8; }

@media(max-width:600px) {
    body { padding: 12px; }
}
</style>
</head>

<body>
<div class="container">

<h1>SecureLab Security Dashboard</h1>
<p class="subtitle">
    Passive HTTP and HTTPS monitoring with browser push notifications
</p>

<section class="panel">
    <strong>Current Kali IP:</strong> {{ kali_ip }}<br>
    <strong>Interface:</strong> {{ interface }}<br>
    <strong>Dashboard port:</strong> {{ port }}<br>
    <strong>Dashboard security:</strong> HTTPS
</section>

<section class="panel">
    <h2>Notification Registration</h2>

    <p class="muted">
        Register this browser as either the client or administrator.
        Each device must register separately.
    </p>

    <select id="role">
        <option value="client">Windows Client</option>
        <option value="admin">Administrator</option>
    </select>

    <input
        id="enrollmentCode"
        type="password"
        placeholder="Enter your enrollment code"
        autocomplete="off"
    >

    <button id="enableButton" onclick="enableNotifications()">
        Enable Desktop and Browser Push
    </button>

    <button id="disableButton" onclick="disableNotifications()">
        Unsubscribe This Browser
    </button>

    <p id="notificationStatus" class="status">
        Notifications not registered.
    </p>

    <p class="muted">
        Allow notifications when your browser asks for permission.
    </p>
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

<script>
let lastEventCount = -1;

function setStatus(message, isError = false) {
    const element = document.getElementById(
        "notificationStatus"
    );

    element.textContent = message;
    element.style.color = isError ? "#f87171" : "#4ade80";
}

function decodePublicKey(value) {
    const padding = "=".repeat((4 - value.length % 4) % 4);

    const base64 = (value + padding)
        .replace(/-/g, "+")
        .replace(/_/g, "/");

    const raw = atob(base64);

    return Uint8Array.from(
        raw,
        character => character.charCodeAt(0)
    );
}

async function enableNotifications() {
    try {
        if (!("serviceWorker" in navigator)) {
            throw new Error("Service workers are not supported.");
        }

        if (!("PushManager" in window)) {
            throw new Error("Browser push is not supported.");
        }

        if (!("Notification" in window)) {
            throw new Error("Notifications are not supported.");
        }

        if (Notification.permission === "denied") {
            throw new Error(
                "Notifications are blocked. Enable them in browser settings."
            );
        }

        const role = document.getElementById("role").value;

        const code = document.getElementById(
            "enrollmentCode"
        ).value.trim();

        if (!code) {
            throw new Error("Enter your enrollment code.");
        }

        const permission = await Notification.requestPermission();

        if (permission !== "granted") {
            throw new Error("Notification permission was not granted.");
        }

        setStatus("Registering service worker...");

        const registration = await navigator.serviceWorker.register(
            "/service-worker.js",
            { scope: "/" }
        );

        await navigator.serviceWorker.ready;

        const keyResponse = await fetch(
            "/api/vapid-public-key",
            { cache: "no-store" }
        );

        if (!keyResponse.ok) {
            throw new Error("Could not retrieve VAPID public key.");
        }

        const keyData = await keyResponse.json();

        let subscription =
            await registration.pushManager.getSubscription();

        if (subscription) {
            await subscription.unsubscribe();
        }

        subscription = await registration.pushManager.subscribe({
            userVisibleOnly: true,
            applicationServerKey: decodePublicKey(
                keyData.publicKey
            )
        });

        const response = await fetch("/api/subscribe", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                role: role,
                code: code,
                subscription: subscription.toJSON()
            })
        });

        const result = await response.json();

        if (!response.ok) {
            await subscription.unsubscribe();

            throw new Error(
                result.error || "Registration failed."
            );
        }

        setStatus(
            role + " registered successfully. " +
            "Desktop and browser push are enabled."
        );

    } catch (error) {
        console.error(error);
        setStatus(error.message, true);
    }
}

async function disableNotifications() {
    try {
        const registration = await navigator.serviceWorker.getRegistration(
            "/"
        );

        if (!registration) {
            setStatus("No service worker registration found.");
            return;
        }

        const subscription =
            await registration.pushManager.getSubscription();

        if (!subscription) {
            setStatus("This browser is not subscribed.");
            return;
        }

        await fetch("/api/unsubscribe", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                endpoint: subscription.endpoint
            })
        });

        await subscription.unsubscribe();

        setStatus("This browser has been unsubscribed.");

    } catch (error) {
        setStatus(error.message, true);
    }
}

async function updateDashboard() {
    try {
        const response = await fetch(
            "/api/alerts",
            { cache: "no-store" }
        );

        if (!response.ok) {
            throw new Error("Dashboard API failed.");
        }

        const data = await response.json();

        document.getElementById("httpCount").textContent =
            data.http_count;

        document.getElementById("httpsCount").textContent =
            data.https_count;

        document.getElementById("totalCount").textContent =
            data.total_count;

        const tbody = document.getElementById("eventsBody");

        tbody.replaceChildren();

        if (!data.events.length) {
            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 7;
            cell.className = "muted";
            cell.textContent = "No events detected yet.";

            row.appendChild(cell);
            tbody.appendChild(row);

            return;
        }

        for (const event of data.events) {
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

            for (let i = 0; i < values.length; i++) {
                const cell = document.createElement("td");

                if (i === 0) {
                    const badge = document.createElement("span");

                    badge.className =
                        event.category === "HTTP"
                        ? "badge badge-http"
                        : "badge badge-https";

                    badge.textContent = event.category;

                    cell.appendChild(badge);
                } else {
                    cell.textContent = values[i] || "-";
                }

                row.appendChild(cell);
            }

            tbody.appendChild(row);
        }

        lastEventCount = data.total_count;

    } catch (error) {
        console.error("Dashboard update failed:", error);
    }
}

updateDashboard();

setInterval(updateDashboard, 2000);
</script>

</body>
</html>
"""


# --------------------------------------------------
# APPLICATION STARTUP
# --------------------------------------------------

if __name__ == "__main__":

    info = get_network_info()

    if not config.VAPID_PRIVATE_KEY.exists():
        raise SystemExit(
            "Generate VAPID keys first using generate_vapid.py"
        )

    if not config.VAPID_PUBLIC_KEY.exists():
        raise SystemExit("VAPID public key is missing")

    if not config.CERT_FILE.exists():
        raise SystemExit(
            f"Dashboard certificate not found: {config.CERT_FILE}"
        )

    if not config.KEY_FILE.exists():
        raise SystemExit(
            f"Dashboard private key not found: {config.KEY_FILE}"
        )

    watcher = threading.Thread(
        target=notification_watcher,
        daemon=True
    )

    watcher.start()

    print("=" * 55)
    print("SECURELAB NOTIFICATION DASHBOARD")
    print("=" * 55)
    print("Kali IP:", info["kali_ip"])
    print("Interface:", info["interface"])
    print(
        f"Dashboard: https://{info['kali_ip']}:{config.DASHBOARD_PORT}"
    )
    print("HTTP and HTTPS log watcher: ACTIVE")
    print("Browser push notification service: READY")
    print("Recipients: Administrator and Client")
    print("Press CTRL+C to stop.")
    print("=" * 55)

    app.run(
        host=config.DASHBOARD_HOST,
        port=config.DASHBOARD_PORT,
        debug=False,
        use_reloader=False,
        ssl_context=(
            str(config.CERT_FILE),
            str(config.KEY_FILE)
        )
    )
