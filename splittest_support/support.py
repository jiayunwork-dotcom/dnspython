"""Helpers for split-nameserver resolver tests.

A tiny threaded UDP DNS server (stdlib only, so no trio dependency) and
a matching fake ``dns.nameserver.Nameserver`` so tests can point the
resolver at deterministic in-process upstreams.
"""

import socket
import threading

import dns.asyncbackend
import dns.asyncquery
import dns.message
import dns.nameserver
import dns.query


class ThreadedDNSServer:
    """A UDP DNS server running in a background thread.

    *handler(request_message)* returns the response message (or a list
    of response messages, or None to drop).
    """

    def __init__(self, handler, address="127.0.0.1"):
        self.handler = handler
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((address, 0))
        self.address = self.sock.getsockname()
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.queries = []

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        try:
            # unblock recvfrom
            wake = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                wake.sendto(b"\x00", self.address)
            finally:
                wake.close()
        except OSError:
            pass
        self.thread.join(timeout=5)
        self.sock.close()

    def _run(self):
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                wire, peer = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                request = dns.message.from_wire(wire)
            except Exception:
                continue
            self.queries.append(request)
            try:
                result = self.handler(request)
            except Exception:
                continue
            if result is None:
                continue
            if not isinstance(result, list):
                result = [result]
            for response in result:
                if isinstance(response, dns.message.Message):
                    out = response.to_wire()
                else:
                    out = response
                try:
                    self.sock.sendto(out, peer)
                except OSError:
                    pass


class FakeNameserver(dns.nameserver.Nameserver):
    """A Nameserver that sends plain UDP to an in-process test server."""

    def __init__(self, address, port):
        super().__init__()
        self.address = address
        self.port = port

    def __str__(self):
        return f"Fake:{self.address}@{self.port}"

    def kind(self):
        return "Fake"

    def is_always_max_size(self):
        return False

    def answer_nameserver(self):
        return self.address

    def answer_port(self):
        return self.port

    def query(
        self,
        request,
        timeout,
        source,
        source_port,
        max_size,
        one_rr_per_rrset=False,
        ignore_trailing=False,
    ):
        return dns.query.udp(
            request,
            self.address,
            timeout=timeout,
            port=self.port,
            source=source,
            source_port=source_port,
            raise_on_truncation=True,
            one_rr_per_rrset=one_rr_per_rrset,
            ignore_trailing=ignore_trailing,
            ignore_errors=True,
            ignore_unexpected=True,
        )

    async def async_query(
        self,
        request,
        timeout,
        source,
        source_port,
        max_size,
        backend: dns.asyncbackend.Backend,
        one_rr_per_rrset=False,
        ignore_trailing=False,
    ):
        return await dns.asyncquery.udp(
            request,
            self.address,
            timeout=timeout,
            port=self.port,
            source=source,
            source_port=source_port,
            raise_on_truncation=True,
            backend=backend,
            one_rr_per_rrset=one_rr_per_rrset,
            ignore_trailing=ignore_trailing,
            ignore_errors=True,
            ignore_unexpected=True,
        )
