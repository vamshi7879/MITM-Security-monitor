import ssl

from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from network_config import get_network_info
from lab_page import render_page


HOST = "0.0.0.0"
PORT = 8443

PROJECT_DIR = Path.home() / "MITM_Project"

CERT_FILE = PROJECT_DIR / "test_files" / "certs" / "server.crt"
KEY_FILE = PROJECT_DIR / "test_files" / "certs" / "server.key"


class HTTPSHandler(BaseHTTPRequestHandler):

    def send_page(self, content, status=200):
        encoded = content.encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()

        self.wfile.write(encoded)

    def do_GET(self):
        print(
            f"[HTTPS REQUEST] "
            f"Client: {self.client_address[0]} | "
            f"Method: GET | "
            f"Path: {self.path}"
        )

        self.send_page(render_page(secure=True))

    def do_POST(self):
        # Read and discard the request body.
        content_length = int(self.headers.get("Content-Length", 0))

        if content_length > 0:
            self.rfile.read(content_length)

        parsed_path = urlparse(self.path)

        print(
            f"[HTTPS POST] "
            f"Client: {self.client_address[0]} | "
            f"Method: POST | "
            f"Path: {parsed_path.path} | "
            f"Body: discarded"
        )

        response = """
        <!DOCTYPE html>
        <html>
        <head>
            <title>SecureLab HTTPS Test</title>
            <style>
                body {
                    background: #0b1120;
                    color: white;
                    font-family: Arial;
                    text-align: center;
                    padding: 80px 20px;
                }
            </style>
        </head>
        <body>
            <h1>HTTPS Lab Test Completed</h1>
            <p>TLS was used for this connection.</p>
            <p>The submitted form body was discarded.</p>
            <a href="/" style="color:#60a5fa">Return</a>
        </body>
        </html>
        """

        self.send_page(response)

    def log_message(self, format_string, *args):
        return


def main():
    info = get_network_info()

    if not CERT_FILE.exists() or not KEY_FILE.exists():
        raise FileNotFoundError(
            "TLS certificate or private key is missing. "
            "Generate them in test_files/certs first."
        )

    server = ThreadingHTTPServer(
        (HOST, PORT),
        HTTPSHandler
    )

    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

    tls_context.load_cert_chain(
        certfile=str(CERT_FILE),
        keyfile=str(KEY_FILE)
    )

    server.socket = tls_context.wrap_socket(
        server.socket,
        server_side=True
    )

    print("=" * 45)
    print("SECURELAB HTTPS SERVER")
    print("=" * 45)
    print("Kali IP:", info["kali_ip"])
    print("Interface:", info["interface"])
    print("Port:", PORT)
    print(f"Open from your Windows device: https://{info['kali_ip']}:{PORT}")
    print("TLS is enabled.")
    print("Form contents are discarded.")
    print("Press Ctrl+C to stop.")
    print("=" * 45)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nHTTPS server stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
