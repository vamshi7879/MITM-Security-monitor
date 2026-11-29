from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
from pathlib import Path

from network_config import get_network_info
from lab_page import render_page


HOST = "0.0.0.0"
PORT = 8000


class HTTPHandler(BaseHTTPRequestHandler):

    def send_page(self, content, status=200):
        encoded = content.encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()

        self.wfile.write(encoded)

    def do_GET(self):
        print(
            f"[HTTP REQUEST] "
            f"Client: {self.client_address[0]} | "
            f"Method: GET | "
            f"Path: {self.path}"
        )

        self.send_page(render_page(secure=False))

    def do_POST(self):
        # Read and discard the form body.
        # Never print, save, or log submitted credentials.
        content_length = int(self.headers.get("Content-Length", 0))

        if content_length > 0:
            self.rfile.read(content_length)

        parsed_path = urlparse(self.path)

        print(
            f"[HTTP POST] "
            f"Client: {self.client_address[0]} | "
            f"Method: POST | "
            f"Path: {parsed_path.path} | "
            f"Body: discarded"
        )

        response = """
        <!DOCTYPE html>
        <html>
        <head>
            <title>SecureLab HTTP Test</title>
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
            <h1>HTTP Lab Test Completed</h1>
            <p>The submitted form body was discarded.</p>
            <p>No credentials were stored.</p>
            <a href="/" style="color:#60a5fa">Return</a>
        </body>
        </html>
        """

        self.send_page(response)

    def log_message(self, format_string, *args):
        # Avoid printing unnecessary default server messages.
        return


def main():
    info = get_network_info()

    server = ThreadingHTTPServer(
        (HOST, PORT),
        HTTPHandler
    )

    print("=" * 45)
    print("SECURELAB HTTP SERVER")
    print("=" * 45)
    print("Kali IP:", info["kali_ip"])
    print("Interface:", info["interface"])
    print("Listening address:", HOST)
    print("Port:", PORT)
    print(f"Open from your Windows device: http://{info['kali_ip']}:{PORT}")
    print("Form contents are discarded.")
    print("Press Ctrl+C to stop.")
    print("=" * 45)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nHTTP server stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
