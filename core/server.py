import asyncio
import ipaddress
import logging
import socket
import struct
import dns.flags
import dns.message

logger = logging.getLogger("BastionServer")

# UDP reply size limits: 512 bytes without EDNS (RFC 1035). With EDNS, honor the
# client's advertised size up to 1232 bytes to avoid IP fragmentation.
UDP_CLASSIC_PAYLOAD = 512
UDP_MAX_PAYLOAD = 1232


def normalize_client_ip(raw_addr):
    """
    Normalizes any incoming socket IP string (including IPv6-mapped IPv4 like ::ffff:192.168.1.50
    or scoped link-local fe80::1%eth0) into a canonical IP string.
    """
    if not raw_addr:
        return "0.0.0.0"
    s = str(raw_addr).strip()
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(s)
        if getattr(ip_obj, "ipv4_mapped", None) is not None:
            return str(ip_obj.ipv4_mapped)
        return str(ip_obj)
    except ValueError:
        return s.removeprefix("::ffff:")


def fit_udp_response(response_wire, query_msg):
    """
    Returns `response_wire` unchanged when it fits the client's UDP limit. Otherwise
    returns a reply with no records and the TC bit set, so the client retries over TCP.
    """
    if len(response_wire) <= UDP_CLASSIC_PAYLOAD:
        return response_wire
    if query_msg.edns >= 0:
        limit = max(UDP_CLASSIC_PAYLOAD, min(query_msg.payload, UDP_MAX_PAYLOAD))
        if len(response_wire) <= limit:
            return response_wire

    reply = dns.message.make_response(query_msg, pad=0)
    reply.question = reply.question[:1]
    # Keep the original header flags and response code, and mark the reply truncated.
    flags, = struct.unpack("!H", response_wire[2:4])
    reply.flags = flags | dns.flags.TC
    if query_msg.edns >= 0:
        reply.use_edns(
            0,
            ednsflags=query_msg.ednsflags & dns.flags.DO,
            payload=UDP_MAX_PAYLOAD,
            request_payload=query_msg.payload,
        )
    return reply.to_wire()


class DNSProxyProtocol(asyncio.DatagramProtocol):
    def __init__(self, resolver, engine):
        self.resolver = resolver
        self.engine = engine
        self.transport = None
        self._inflight_queries = 0
        self._reads_paused = False
        self._pause_at = 2048
        self._resume_at = 1024
        self._on_task_done = self._query_finished

    def connection_made(self, transport):
        self.transport = transport
        logger.info("Bastion UDP proxy listener active on port 53")

    def datagram_received(self, data, addr):
        client_ip = normalize_client_ip(addr[0] if addr else "")
        if not self.resolver.check_perimeter_source_ip(client_ip, proto="UDP", record_drop=True):
            return
        task = asyncio.create_task(self.handle_query(data, addr, client_ip=client_ip))
        self._inflight_queries += 1
        task.add_done_callback(self._on_task_done)
        if self._inflight_queries >= self._pause_at and not self._reads_paused and self.transport:
            self.transport.pause_reading()
            self._reads_paused = True

    def _query_finished(self, task):
        self._inflight_queries = max(0, self._inflight_queries - 1)
        if self._reads_paused and self._inflight_queries <= self._resume_at and self.transport:
            self.transport.resume_reading()
            self._reads_paused = False

    async def handle_query(self, data, addr, client_ip=None):
        try:
            if not client_ip:
                client_ip = normalize_client_ip(addr[0] if addr else "")
                if not self.resolver.check_perimeter_source_ip(client_ip, proto="UDP", record_drop=True):
                    return

            query_msg = dns.message.from_wire(data)
            if not query_msg.question:
                return

            domain = query_msg.question[0].name.to_text().rstrip(".")

            # 1. Fast-path / Group-aware resolution preserving exact raw DNS wire bytes
            response_wire, action, category = await self.resolver.resolve_wire_query(
                data, query_msg, client_ip, is_tcp=False, perimeter_checked=True
            )

            # 2. Send the wire response back immediately (truncated if too large for UDP)
            if response_wire and self.transport:
                self.transport.sendto(fit_udp_response(response_wire, query_msg), addr)

            # 3. If uncategorized and AI Engine is active, queue for background Gemini AI evaluation
            if action == "allow" and category is None and self.resolver.is_ai_enabled():
                self.engine.enqueue(domain)

        except (dns.exception.DNSException, IndexError, KeyError) as e:
            logger.debug("Ignored malformed UDP query from %s: %s", addr, e)
        except Exception:
            logger.exception("Unexpected error handling UDP query from %s:", addr)


async def handle_dns_tcp_client(reader, writer, resolver, engine):
    """
    RFC 1035 / RFC 7766 DNS-over-TCP connection handler.
    Each DNS message over TCP is prefixed with a 2-byte big-endian unsigned length integer (!H).
    Supports multiple pipelined queries over a single persistent TCP connection.
    """
    peer = writer.get_extra_info("peername")
    client_ip = normalize_client_ip(peer[0] if peer else "0.0.0.0")

    if not resolver.check_perimeter_source_ip(client_ip, proto="TCP", record_drop=True):
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
        return

    try:
        while True:
            hdr = await asyncio.wait_for(reader.readexactly(2), timeout=10.0)
            msg_len, = struct.unpack("!H", hdr)
            if msg_len == 0:
                break

            data = await asyncio.wait_for(reader.readexactly(msg_len), timeout=5.0)
            query_msg = dns.message.from_wire(data)
            if not query_msg.question:
                continue

            domain = query_msg.question[0].name.to_text().rstrip(".")

            response_wire, action, category = await resolver.resolve_wire_query(
                data, query_msg, client_ip, is_tcp=True
            )

            if response_wire:
                tcp_frame = struct.pack("!H", len(response_wire)) + response_wire
                writer.write(tcp_frame)
                await writer.drain()

            if action == "allow" and category is None and resolver.is_ai_enabled():
                engine.enqueue(domain)

    except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionResetError, BrokenPipeError):
        pass
    except (dns.exception.DNSException, IndexError, KeyError) as e:
        logger.debug("Ignored malformed TCP query from %s: %s", client_ip, e)
    except Exception:
        logger.exception("Unexpected error handling TCP query from %s:", client_ip)
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


def create_dual_stack_udp_socket(port=53):
    """Creates a single UDP socket bound to :: with IPV6_V6ONLY=0 to accept both IPv4 and IPv6."""
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.bind(("::", port))
        sock.setblocking(False)
        return sock
    except Exception:
        sock.close()
        raise


def create_dual_stack_tcp_socket(port=53):
    """Creates a TCP DNS socket bound to :: that accepts IPv4 and IPv6 clients."""
    sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.bind(("::", port))
        sock.listen(socket.SOMAXCONN)
        sock.setblocking(False)
        return sock
    except Exception:
        sock.close()
        raise


def create_dns_listener_sockets(port=53):
    """Create UDP/TCP DNS sockets; fall back to IPv4 if dual-stack is unavailable."""
    udp_sock = None
    tcp_sock = None
    try:
        udp_sock = create_dual_stack_udp_socket(port)
        tcp_sock = create_dual_stack_tcp_socket(port)
        return udp_sock, tcp_sock, True
    except OSError:
        if udp_sock is not None:
            udp_sock.close()
        if tcp_sock is not None:
            tcp_sock.close()

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        udp_sock.bind(("0.0.0.0", port))
        udp_sock.setblocking(False)

        tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp_sock.bind(("0.0.0.0", port))
        tcp_sock.listen(socket.SOMAXCONN)
        tcp_sock.setblocking(False)
        return udp_sock, tcp_sock, False
    except Exception:
        udp_sock.close()
        tcp_sock.close()
        raise
