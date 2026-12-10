import pathlib
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import unittest
from urllib.error import HTTPError
from urllib.parse import unquote
from urllib.request import urlopen

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from probe import build_path, make_handler, parse_origin, send_probe  # noqa: E402


class ProbeTests(unittest.TestCase):
    def test_payload_stays_in_one_segment_and_ends_at_page(self):
        path = build_path("/v.aspx", "127.0.0.1", 8000, "a" * 24)
        segment = unquote(path.split("/")[1])
        self.assertEqual(len(segment), 247)
        self.assertIn("With New Net.WebClient", segment)
        self.assertIn("naaaaaaaaaaaaaaaaaaaaaaaa", segment)
        self.assertTrue(path.endswith("/..%20/v.aspx"))

    def test_listener_only_accepts_matching_nonce(self):
        event = threading.Event()
        observations = []
        server = HTTPServer(("127.0.0.1", 0), make_handler("/nmatch", event, observations))
        server.timeout = 1
        worker = threading.Thread(target=lambda: [server.handle_request() for _ in range(2)])
        worker.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            with self.assertRaises(HTTPError):
                urlopen(base + "/nwrong", timeout=2)
            self.assertFalse(event.is_set())
            with urlopen(base + "/nmatch", timeout=2) as response:
                self.assertEqual(response.read(), b"you are vulnerable\n")
            self.assertTrue(event.is_set())
            self.assertEqual(observations, ["127.0.0.1"])
        finally:
            worker.join(timeout=2)
            server.server_close()

    def test_sender_preserves_encoded_request_path(self):
        seen = []

        class TargetHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                self.send_response(200)
                self.end_headers()

            def log_message(self, format, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), TargetHandler)
        worker = threading.Thread(target=server.handle_request)
        worker.start()
        try:
            path = build_path("/v.aspx", "127.0.0.1", 8000, "b" * 24)
            target = parse_origin(f"http://127.0.0.1:{server.server_port}")
            self.assertEqual(send_probe(target, path, 2, False), "HTTP/1.0 200 OK")
            self.assertEqual(seen, [path])
        finally:
            worker.join(timeout=2)
            server.server_close()


if __name__ == "__main__":
    unittest.main()
