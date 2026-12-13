"""Independent client against the TLS socket inherited from the Rust lab."""
import imaplib
import socket
import ssl
import sys


class LabClient(imaplib.IMAP4):
    def _create_socket(self, timeout):
        stream = socket.socket(fileno=0)
        stream.settimeout(10)
        tls = ssl.create_default_context(cafile=sys.argv[1])
        return tls.wrap_socket(stream, server_hostname="mail.example.test")


client = LabClient()
assert client.login("a@one.test", "synthetic")[0] == "OK"
assert client.list()[0] == "OK"
payload = b"Subject: large\r\n\r\n" + b"0123456789\r\n" * 12000
assert client.append("INBOX", None, None, payload)[0] == "OK"
assert client.select("INBOX") == ("OK", [b"1"])
assert client.uid("search", None, "SUBJECT", "large") == ("OK", [b"1"])
status, reply = client.uid("fetch", "1", "(UID BODY.PEEK[])")
assert status == "OK" and reply[0][1] == payload
status, reply = client.fetch("1", "(BODY.PEEK[]<65530.31>)")
assert status == "OK" and reply[0][1] == payload[65530:65561]
assert client.store("1", "+FLAGS", r"(\Deleted)")[0] == "OK"
assert client.expunge() == ("OK", [b"1"])
assert client.close()[0] == "OK"
assert client.logout()[0] == "BYE"
