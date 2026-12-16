import json
import socket
import threading
import unittest
from unittest.mock import patch

import probes


class MinecraftTests(unittest.TestCase):
    def check(self, response, expected):
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            server.settimeout(2)
            port = server.getsockname()[1]
            received = []

            def worker():
                with server.accept()[0] as client:
                    client.settimeout(2)
                    request = bytearray()
                    target = None
                    while target is None or len(request) < target:
                        block = client.recv(256)
                        if not block:
                            return
                        request.extend(block)
                        target = 1 + request[0] + 2
                    received.append(bytes(request))
                    client.sendall(response)

            th = threading.Thread(target=worker, daemon=True)
            th.start()
            result = probes.measure(dict(kind="minecraft",host="127.0.0.1",port=port))
            th.join(3)
            self.assertFalse(th.is_alive())
            self.assertEqual(result[0],expected)
            self.assertEqual(received[0][-3:],b"\x01\x01\x00") # state=status, packetLen=1, ID=0
            self.assertNotIn("SecretUser",result[1])

    def test_valid_response_no_details_leak(self):
        payload=json.dumps({"version":{"protocol":775},"players":{"sample":[{"name":"SecretUser"}]}}).encode()
        packet=b"\x00"+probes.varint(len(payload))+payload
        self.check(probes.varint(len(packet))+packet,"ok")

    def test_oversize_or_malformed(self):
        for sample in (probes.varint(131073),b"\x05\x00\x02{}",b"\x03\x00\x01x"):
            self.check(sample,"unknown")

    def test_unavailable(self):
        with patch("probes.socket.create_connection",side_effect=ConnectionRefusedError()):
            self.assertEqual(probes.measure(dict(kind="minecraft",host="127.0.0.1",port=30065))[0],"down")

    def test_config(self):
        row=dict(kind="minecraft",host="127.0.0.1",port=30065,name="Demo",group="game",hint="Demo")
        self.assertEqual(probes.validate({"checks":[row]})["checks"][0]["kind"],"minecraft")
        with self.assertRaises(ValueError):
            probes.validate({"checks":[dict(row,port=0)]})


if __name__ == "__main__":
    unittest.main()
