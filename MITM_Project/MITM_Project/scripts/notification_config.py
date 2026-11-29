
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]
TEST_DIR = PROJECT_DIR / "test_files"

HTTP_LOG = TEST_DIR / "alerts.log"
HTTPS_LOG = TEST_DIR / "https_alerts.log"

PUSH_DIR = TEST_DIR / "push"

VAPID_PRIVATE_KEY = PUSH_DIR / "vapid_private.pem"
VAPID_PUBLIC_KEY = PUSH_DIR / "vapid_public.txt"

SUBSCRIPTIONS_FILE = PUSH_DIR / "subscriptions.json"

CERT_FILE = TEST_DIR / "certs" / "dashboard.crt"
KEY_FILE = TEST_DIR / "certs" / "dashboard.key"

DASHBOARD_HOST = "0.0.0.0"
DASHBOARD_PORT = 5000

# Change these two values to your own long random enrollment codes.
# Use different codes for the administrator and client.
ADMIN_ENROLLMENT_CODE = "1163af39305d09a315d028c0d79d62c9e0b0330464de64fb"
CLIENT_ENROLLMENT_CODE = "4ec5b0c55b7c04e02a2b09fded0962779c25ad182d954f4c"

VAPID_SUBJECT = "mailto:admin@example.com"

POLL_INTERVAL = 1
