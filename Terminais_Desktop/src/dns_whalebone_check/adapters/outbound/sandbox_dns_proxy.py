"""Mini-proxy/resolver DNS local em Python (127.0.0.1:<porta>) para o Modo Sandbox."""

from __future__ import annotations

from collections import deque
import socket
import threading
from typing import Deque, List, Optional, Sequence

import dns.edns
import dns.flags
import dns.message
import dns.query

from dns_whalebone_check.domain.models import Edns0Option


def inject_edns0_into_packet(
    raw_packet: bytes,
    edns0_options: Sequence[Edns0Option],
) -> bytes:
    """
    Decodifica um pacote DNS wire, injeta as opções EDNS0 configuradas (se houver)
    e retorna os bytes prontos para encaminhamento ao servidor upstream.
    Se edns0_options estiver vazio, não adiciona seção EDNS0.
    """
    if not edns0_options:
        return raw_packet

    msg = dns.message.from_wire(raw_packet)
    existing_opts = list(msg.options) if msg.edns >= 0 else []
    new_opts = [dns.edns.GenericOption(opt.code, opt.payload_bytes()) for opt in edns0_options]
    msg.use_edns(edns=0, payload=4096, options=existing_opts + new_opts)
    return msg.to_wire()


class SandboxDnsProxyAdapter:
    """
    Proxy DNS local efêmero em 127.0.0.1 (sem root, sem alterar /etc/resolv.conf).
    Encaminha consultas para o servidor DNS upstream injetando opções EDNS0 quando configuradas.
    """

    def __init__(self, timeout: float = 2.5, upstream_port: int = 53) -> None:
        self._timeout = timeout
        self._upstream_port = upstream_port
        self._upstream_dns: str = ""
        self._edns0_options: List[Edns0Option] = []
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._port: int = 0
        self._lock = threading.Lock()
        self.forwarded_packets: Deque[bytes] = deque(maxlen=100)

    @property
    def port(self) -> int:
        return self._port

    def start(self, upstream_dns: str, edns0_options: Sequence[Edns0Option] = ()) -> int:
        """Inicia o servidor UDP local em 127.0.0.1:<porta_efemera>."""
        if self._sock is not None:
            self.stop()

        with self._lock:
            self._upstream_dns = upstream_dns
            self._edns0_options = list(edns0_options)
            self._stop_event.clear()
            self.forwarded_packets.clear()

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(0.2)
        self._sock = sock
        self._port = int(sock.getsockname()[1])

        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        return self._port

    def set_upstream(self, upstream_dns: str) -> None:
        with self._lock:
            self._upstream_dns = upstream_dns

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self._port = 0

    def _serve_loop(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                data, client_addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            threading.Thread(
                target=self._handle_query,
                args=(data, client_addr),
                daemon=True,
            ).start()

    def _handle_query(self, raw_data: bytes, client_addr: tuple) -> None:
        with self._lock:
            upstream = self._upstream_dns
            edns_opts = list(self._edns0_options)

        try:
            wire_out = inject_edns0_into_packet(raw_data, edns_opts)
            self.forwarded_packets.append(wire_out)

            query_msg = dns.message.from_wire(wire_out)
            try:
                resp = dns.query.udp(query_msg, upstream, port=self._upstream_port, timeout=self._timeout)
                if resp.flags & dns.flags.TC:
                    resp = dns.query.tcp(query_msg, upstream, port=self._upstream_port, timeout=self._timeout)
            except Exception:
                resp = dns.query.tcp(query_msg, upstream, port=self._upstream_port, timeout=self._timeout)

            if self._sock is not None and not self._stop_event.is_set():
                self._sock.sendto(resp.to_wire(), client_addr)
        except Exception:
            pass
