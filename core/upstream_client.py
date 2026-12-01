import asyncio
import ipaddress
import logging
import secrets
import socket
import ssl
import struct
import threading
import time
import urllib.parse
import urllib.request

try:
    import httpx
except ImportError:
    httpx = None

import dns.edns
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.reversename

from core.policy_engine import KNOWN_DOT_SNI_BY_IP

logger = logging.getLogger("BastionUpstream")

# Error replies that may legitimately omit the question section. None of these
# are cached; NXDOMAIN is deliberately excluded because it can be.
_QUESTIONLESS_RCODES = frozenset({
    dns.rcode.FORMERR, dns.rcode.SERVFAIL, dns.rcode.NOTIMP, dns.rcode.REFUSED,
})


def _wire_question_key(wire):
    """
    Return the first question of a DNS message as comparable bytes (name with
    ASCII case folded, then type and class), or None if it cannot be read.
    """
    offset = 12
    while offset < len(wire):
        length = wire[offset]
        if length == 0:
            end = offset + 1
            if end + 4 > len(wire):
                return None
            # Label length octets are 0-63, so lower() only changes name letters.
            return wire[12:end].lower() + wire[end:end + 4]
        if length > 63:  # A compression pointer is not valid in the first question.
            return None
        offset += 1 + length
    return None


def _udp_reply_matches(data, expected_question):
    """True if `data` is a response to the question that was sent."""
    if len(data) < 12:
        return False
    flags, question_count = struct.unpack("!HH", data[2:6])
    if not flags & 0x8000:  # QR bit: must be a response.
        return False
    if question_count == 0:
        return (flags & 0x000F) in _QUESTIONLESS_RCODES
    return question_count == 1 and _wire_question_key(data) == expected_question


class _AsyncUDPUpstreamProtocol(asyncio.DatagramProtocol):
    def __init__(self, upstream_client, endpoint):
        self.upstream_client = upstream_client
        self.endpoint = endpoint
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.upstream_client._dispatch_udp_response(self.endpoint, data)

    def error_received(self, exc):
        self.upstream_client._fail_udp_endpoint(self.endpoint, exc)

    def connection_lost(self, exc):
        self.upstream_client._udp_connection_lost(self.endpoint, exc)


class UpstreamClient:
    """
    Handles all outbound DNS transport protocols (UDP, TCP, DoT :853, DoH :443),
    DNSSEC EDNS0 DO-bit preparation, Conditional LAN / PTR forwarding, parallel/failover
    routing strategies, and TLS handshake telemetry.
    """
    def __init__(
        self,
        client_manager=None,
        record_latency_fn=None,
        record_servfail_fn=None,
        record_event_fn=None,
    ):
        self.client_manager = client_manager
        self._record_latency_fn = record_latency_fn
        self._record_servfail_fn = record_servfail_fn
        self._record_event_fn = record_event_fn
        self._last_operational_event_at = {}
        self._udp_transports = {}
        self._udp_pending = {}
        self._udp_transport_lock = asyncio.Lock()
        self._stream_pools = {}
        self._stream_pool_max_per_target = 8

        self.tls_status_lock = threading.RLock()
        self.last_tls_status = {
            "protocol": "udp",
            "active_encrypted": False,
            "verified": False,
            "cipher": "",
            "tls_version": "",
            "sni": "",
            "endpoint": "",
            "latency_ms": 0.0,
            "last_ok_ts": None,
            "last_error": "",
        }
        self._doh_httpx_client = None
        self._dot_ssl_context = ssl.create_default_context()
        self._resolved_host_cache = {}  # host -> (resolved_ip, expires_at)

    def _record_latency(self, elapsed_ms):
        if callable(self._record_latency_fn):
            try:
                self._record_latency_fn(elapsed_ms)
            except Exception:
                pass

    def _record_servfail(self):
        if callable(self._record_servfail_fn):
            try:
                self._record_servfail_fn()
            except Exception:
                pass

    def _record_event(self, event_type, summary, severity="WARNING", details=None):
        if callable(self._record_event_fn):
            now = time.monotonic()
            if now - self._last_operational_event_at.get(str(event_type), 0.0) < 10.0:
                return
            self._last_operational_event_at[str(event_type)] = now
            try:
                self._record_event_fn(event_type, summary, severity=severity, details=details or {})
            except Exception:
                pass

    def get_tls_status_snapshot(self, proto_mode="udp", active_upstreams=None, fallback_latency_ms=0.0):
        active_ups = list(active_upstreams or [])
        with self.tls_status_lock:
            tls_stat = dict(self.last_tls_status)

        proto = str(proto_mode or "udp").lower()
        tls_stat["protocol"] = proto
        tls_stat["active_encrypted"] = proto in ("dot", "doh") or any(
            u.startswith(("tls://", "https://")) for u in active_ups
        )
        if not tls_stat.get("endpoint") and active_ups:
            tls_stat["endpoint"] = active_ups[0]
        if not tls_stat.get("latency_ms") and fallback_latency_ms > 0:
            tls_stat["latency_ms"] = round(float(fallback_latency_ms), 1)
        return tls_stat

    # ---- Wire & DNSSEC Helpers ----
    @staticmethod
    def is_tc_truncated(wire_bytes):
        if not wire_bytes or len(wire_bytes) < 4:
            return False
        flags, = struct.unpack("!H", wire_bytes[2:4])
        return bool(flags & 0x0200)

    @staticmethod
    def patch_wire_txid(cached_wire, query_wire):
        if not cached_wire or len(cached_wire) < 12 or not query_wire or len(query_wire) < 2:
            return cached_wire
        return query_wire[:2] + cached_wire[2:]

    @staticmethod
    def prepare_outbound_wire(raw_wire, query_msg, dnssec_enabled=False):
        if not dnssec_enabled or query_msg is None:
            return raw_wire
        try:
            if query_msg.edns < 0 or not (query_msg.ednsflags & dns.flags.DO):
                q_copy = dns.message.from_wire(raw_wire)
                payload_sz = max(1232, q_copy.payload if q_copy.edns >= 0 else 1232)
                q_copy.use_edns(edns=0, ednsflags=q_copy.ednsflags | dns.flags.DO, payload=payload_sz)
                return q_copy.to_wire()
        except Exception:
            pass
        return raw_wire

    # ---- Raw Transport Methods (UDP, TCP, DoT, DoH) ----
    async def _get_udp_transport(self, endpoint):
        transport = self._udp_transports.get(endpoint)
        if transport is not None and not transport.is_closing():
            return transport

        async with self._udp_transport_lock:
            transport = self._udp_transports.get(endpoint)
            if transport is not None and not transport.is_closing():
                return transport

            loop = asyncio.get_running_loop()
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _AsyncUDPUpstreamProtocol(self, endpoint),
                remote_addr=endpoint,
            )
            self._udp_transports[endpoint] = transport
            return transport

    def _dispatch_udp_response(self, endpoint, data):
        if not data or len(data) < 2:
            return
        txid, = struct.unpack("!H", data[:2])
        pending = self._udp_pending.get((endpoint, txid))
        if pending is None:
            return
        future, expected_question = pending
        if future.done():
            return
        if not _udp_reply_matches(data, expected_question):
            # Keep waiting: the genuine reply may still arrive before the timeout.
            logger.debug("Ignored non-matching UDP reply from upstream %s:%s", *endpoint)
            return
        future.set_result(data)

    def _fail_udp_endpoint(self, endpoint, exc):
        for (pending_endpoint, _), (future, _question) in list(self._udp_pending.items()):
            if pending_endpoint == endpoint and not future.done():
                future.set_exception(exc)

    def _udp_connection_lost(self, endpoint, exc):
        transport = self._udp_transports.get(endpoint)
        if transport is not None and transport.is_closing():
            self._udp_transports.pop(endpoint, None)
        if exc is not None:
            self._fail_udp_endpoint(endpoint, exc)

    async def send_raw_udp_query(self, raw_wire, host, port=53, timeout=1.8):
        if not raw_wire or len(raw_wire) < 2:
            raise ValueError("DNS query wire message is too short")
        expected_question = _wire_question_key(raw_wire)
        if expected_question is None:
            raise ValueError("DNS query wire message has no readable question")
        loop = asyncio.get_running_loop()
        endpoint = (host, int(port))
        transport = await self._get_udp_transport(endpoint)

        # Use a private in-flight ID so concurrent clients that reuse their own
        # DNS transaction IDs can safely share this upstream UDP socket. Random
        # IDs also preserve the transaction-ID entropy used to resist spoofing.
        for _ in range(512):
            txid = secrets.randbits(16)
            if (endpoint, txid) not in self._udp_pending:
                break
        else:
            raise OSError("No free DNS transaction IDs for upstream")

        fut = loop.create_future()
        pending_key = (endpoint, txid)
        pending = (fut, expected_question)
        self._udp_pending[pending_key] = pending
        try:
            transport.sendto(struct.pack("!H", txid) + raw_wire[2:])
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            if self._udp_pending.get(pending_key) is pending:
                self._udp_pending.pop(pending_key, None)

    async def send_raw_tcp_query(self, raw_wire, host, port=53, timeout=2.5):
        return await self._send_pooled_stream_query(
            "tcp", host, int(port), raw_wire, timeout=timeout
        )

    def _get_stream_pool(self, key):
        pool = self._stream_pools.get(key)
        if pool is None:
            pool = {
                # Idle (reader, writer) pairs, plus None markers that wake waiters
                # when a slot is freed. "created" enforces the connection limit.
                "available": asyncio.Queue(),
                "created": 0,
                "create_lock": asyncio.Lock(),
                "writers": set(),
            }
            self._stream_pools[key] = pool
        return pool

    async def _acquire_stream(self, pool, connect_coro, timeout, fresh=False):
        """
        Return an idle or new upstream stream. Waiting for a free slot is bounded
        by `timeout`. With `fresh=True` (a retry), never return an idle stream.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            item = None
            if not (fresh and pool["created"] < self._stream_pool_max_per_target):
                try:
                    item = pool["available"].get_nowait()
                except asyncio.QueueEmpty:
                    async with pool["create_lock"]:
                        has_capacity = pool["created"] < self._stream_pool_max_per_target
                    if not has_capacity:
                        try:
                            item = await asyncio.wait_for(
                                pool["available"].get(), timeout=max(0.0, deadline - loop.time())
                            )
                        except asyncio.TimeoutError:
                            raise TimeoutError("Timed out waiting for a free upstream connection") from None
                    else:
                        item = False  # Nothing idle, but there is room to connect.
                if item is None:
                    continue  # A slot was freed; re-check the pool.

            if item:
                reader, writer = item
                # at_eof() detects an idle connection that the upstream has closed.
                if fresh or writer.is_closing() or reader.at_eof():
                    # Do not await the close: it could delay this query.
                    pool["writers"].discard(writer)
                    writer.close()
                    self._release_stream_slot(pool)
                    continue
                return reader, writer

            async with pool["create_lock"]:
                if pool["created"] >= self._stream_pool_max_per_target:
                    continue
                pool["created"] += 1
            try:
                reader, writer = await asyncio.wait_for(connect_coro(), timeout=timeout)
            except BaseException:
                self._release_stream_slot(pool)
                raise
            pool["writers"].add(writer)
            ssl_obj = writer.get_extra_info("ssl_object")
            if ssl_obj is not None:
                try:
                    pool["tls_info"] = {
                        "cipher": (ssl_obj.cipher() or ("TLS",))[0],
                        "version": ssl_obj.version() or "TLS",
                    }
                except Exception:
                    pool["tls_info"] = {"cipher": "TLS", "version": "TLS"}
            return reader, writer

    @staticmethod
    def _release_stream_slot(pool):
        pool["created"] = max(0, pool["created"] - 1)
        pool["available"].put_nowait(None)

    async def _discard_stream(self, pool, writer):
        pool["writers"].discard(writer)
        self._release_stream_slot(pool)
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
        except Exception:
            pass

    async def _send_pooled_stream_query(
        self, proto, host, port, raw_wire, timeout=2.5,
        ssl_context=None, server_hostname=None,
    ):
        pool_key = (proto, str(host).lower(), int(port), str(server_hostname or "").lower())
        pool = self._get_stream_pool(pool_key)

        async def connect():
            return await asyncio.open_connection(
                host,
                int(port),
                ssl=ssl_context,
                server_hostname=server_hostname if ssl_context is not None else None,
            )

        last_error = None
        for attempt in range(2):
            reader, writer = await self._acquire_stream(pool, connect, timeout, fresh=attempt > 0)
            try:
                writer.write(struct.pack("!H", len(raw_wire)) + raw_wire)
                await asyncio.wait_for(writer.drain(), timeout=timeout)
                hdr = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
                resp_len, = struct.unpack("!H", hdr)
                response = await asyncio.wait_for(reader.readexactly(resp_len), timeout=timeout)
                if writer.is_closing():
                    await self._discard_stream(pool, writer)
                else:
                    pool["available"].put_nowait((reader, writer))
                return response
            except asyncio.CancelledError:
                await self._discard_stream(pool, writer)
                raise
            except Exception as exc:
                last_error = exc
                await self._discard_stream(pool, writer)
                if attempt:
                    raise
        raise last_error or OSError("Upstream stream query failed")

    async def close(self):
        """Close persistent upstream connections during orderly shutdown."""
        writers = set()
        for pool in self._stream_pools.values():
            writers.update(pool["writers"])
        for writer in writers:
            try:
                writer.close()
            except Exception:
                pass
        if writers:
            await asyncio.gather(
                *(writer.wait_closed() for writer in writers), return_exceptions=True
            )
        self._stream_pools.clear()

        for transport in self._udp_transports.values():
            transport.close()
        self._udp_transports.clear()
        self._udp_pending.clear()

        if self._doh_httpx_client is not None:
            try:
                await self._doh_httpx_client.aclose()
            except Exception:
                pass
            self._doh_httpx_client = None

    async def resolve_encrypted_upstream_host(self, host, bootstrap_ips=None):
        try:
            ipaddress.ip_address(host)
            return host
        except ValueError:
            pass
        now = time.time()
        cached = self._resolved_host_cache.get(host)
        if cached and now < cached[1]:
            return cached[0]
        q = dns.message.make_query(host, dns.rdatatype.A)
        q_wire = q.to_wire()
        for bip in (bootstrap_ips or ["1.1.1.1", "9.9.9.9"]):
            try:
                r_wire = await self.send_raw_udp_query(q_wire, bip, port=53, timeout=1.5)
                r_msg = dns.message.from_wire(r_wire)
                for rrset in r_msg.answer:
                    if rrset.rdtype == dns.rdatatype.A:
                        for rdata in rrset:
                            self._resolved_host_cache[host] = (rdata.address, now + 300.0)
                            return rdata.address
            except Exception:
                pass
        return host

    async def send_raw_dot_query(self, raw_wire, host, port=853, sni="", custom_dot_sni="", bootstrap_ips=None, timeout=2.5):
        t0 = time.perf_counter()
        connect_ip = await self.resolve_encrypted_upstream_host(host, bootstrap_ips=bootstrap_ips)
        sni_host = (
            (sni or "").strip()
            or str(custom_dot_sni or "").strip()
            or KNOWN_DOT_SNI_BY_IP.get(host.lower(), host)
        )
        ssl_ctx = self._dot_ssl_context
        try:
            resp_bytes = await self._send_pooled_stream_query(
                "dot", connect_ip, int(port), raw_wire, timeout=timeout,
                ssl_context=ssl_ctx, server_hostname=sni_host,
            )
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            pool = self._stream_pools.get(
                ("dot", str(connect_ip).lower(), int(port), str(sni_host).lower()), {}
            )
            tls_info = pool.get("tls_info") or {}
            with self.tls_status_lock:
                self.last_tls_status = {
                    "protocol": "dot",
                    "active_encrypted": True,
                    "verified": True,
                    "cipher": tls_info.get("cipher", "TLS"),
                    "tls_version": tls_info.get("version", "TLS"),
                    "sni": sni_host,
                    "endpoint": f"tls://{host}:{port}",
                    "latency_ms": elapsed_ms,
                    "last_ok_ts": time.time(),
                    "last_error": "",
                }
            return resp_bytes
        except Exception as e:
            with self.tls_status_lock:
                self.last_tls_status["last_error"] = str(e)
            raise

    @staticmethod
    def sync_doh_post(url, raw_wire, timeout=2.5):
        req = urllib.request.Request(
            url,
            data=raw_wire,
            method="POST",
            headers={
                "Content-Type": "application/dns-message",
                "Accept": "application/dns-message",
                "User-Agent": "Bastion-DNS/3.0",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()

    async def send_raw_doh_query(self, raw_wire, url, timeout=2.5):
        t0 = time.perf_counter()
        parsed_u = urllib.parse.urlparse(url)
        sni_host = parsed_u.hostname or parsed_u.netloc or ""
        try:
            if httpx is not None:
                if self._doh_httpx_client is None:
                    try:
                        self._doh_httpx_client = httpx.AsyncClient(http2=True, verify=True, timeout=timeout)
                    except Exception:
                        self._doh_httpx_client = httpx.AsyncClient(verify=True, timeout=timeout)
                resp = await self._doh_httpx_client.post(
                    url,
                    content=raw_wire,
                    headers={
                        "Content-Type": "application/dns-message",
                        "Accept": "application/dns-message",
                        "User-Agent": "Bastion-DNS/3.0",
                    },
                    timeout=timeout,
                )
                resp.raise_for_status()
                resp_bytes = resp.content
                http_ver = getattr(resp, "http_version", "HTTP/2") or "HTTPS"
            else:
                loop = asyncio.get_running_loop()
                resp_bytes = await loop.run_in_executor(None, self.sync_doh_post, url, raw_wire, timeout)
                http_ver = "HTTPS (RFC 8484)"

            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            with self.tls_status_lock:
                self.last_tls_status = {
                    "protocol": "doh",
                    "active_encrypted": True,
                    "verified": True,
                    "cipher": f"{http_ver} / RFC 8484 Wireformat",
                    "tls_version": "TLSv1.3 (HTTPS)",
                    "sni": sni_host,
                    "endpoint": url,
                    "latency_ms": elapsed_ms,
                    "last_ok_ts": time.time(),
                    "last_error": "",
                }
            return resp_bytes
        except Exception as e:
            with self.tls_status_lock:
                self.last_tls_status["last_error"] = str(e)
            raise

    async def query_single_target(self, target, raw_wire, is_tcp=False, custom_dot_sni="", bootstrap_ips=None):
        proto = target["proto"]
        host = target["host"]
        port = target["port"]

        if proto == "doh":
            return await self.send_raw_doh_query(raw_wire, target["url"], timeout=2.5)
        if proto == "dot":
            return await self.send_raw_dot_query(
                raw_wire,
                host,
                port=port,
                sni=target.get("sni") or "",
                custom_dot_sni=custom_dot_sni,
                bootstrap_ips=bootstrap_ips,
                timeout=2.5,
            )

        if is_tcp:
            return await self.send_raw_tcp_query(raw_wire, host, port=port, timeout=2.5)

        resp_wire = await self.send_raw_udp_query(raw_wire, host, port=port, timeout=1.8)
        if resp_wire and len(resp_wire) >= 12 and self.is_tc_truncated(resp_wire):
            try:
                tcp_wire = await self.send_raw_tcp_query(raw_wire, host, port=port, timeout=2.5)
                if tcp_wire and len(tcp_wire) >= 12:
                    return tcp_wire
            except Exception:
                pass
        return resp_wire

    # ---- Conditional Forwarding & PTR Harvesting ----
    @staticmethod
    def match_conditional_forwarding(domain, rdtype, conditional_enabled, conditional_target, conditional_domain, conditional_networks):
        if not conditional_target or not conditional_enabled:
            return False, None, None

        local_suf = (conditional_domain or "").strip().lower().strip(".")
        if local_suf and (domain == local_suf or domain.endswith("." + local_suf)):
            return True, conditional_target, None

        if rdtype == dns.rdatatype.PTR or domain.endswith((".in-addr.arpa", ".ip6.arpa")):
            try:
                rev_ip_str = dns.reversename.to_address(dns.name.from_text(domain))
                ip_obj = ipaddress.ip_address(rev_ip_str)
                for net in (conditional_networks or ()):
                    if ip_obj in net:
                        return True, conditional_target, str(ip_obj)
                if ip_obj.is_private:
                    return True, conditional_target, str(ip_obj)
            except Exception:
                pass

        return False, None, None

    def harvest_ptr_hostname(self, reverse_ip, resp_wire):
        if not reverse_ip or not resp_wire or self.client_manager is None:
            return
        try:
            resp_msg = dns.message.from_wire(resp_wire)
            for rrset in resp_msg.answer:
                if rrset.rdtype == dns.rdatatype.PTR:
                    for rdata in rrset:
                        target_host = rdata.target.to_text().rstrip(".")
                        if target_host and not target_host.startswith("in-addr.arpa"):
                            short_h = (
                                target_host.split(".")[0]
                                if target_host.endswith((".local", ".lan", ".home"))
                                else target_host
                            )
                            self.client_manager.record_ptr_hostname(reverse_ip, short_h)
                            return
        except Exception:
            pass

    # ---- Failover & Parallel Upstream Network Forwarder ----
    async def forward_upstream_network(
        self,
        raw_wire,
        query_msg=None,
        is_tcp=False,
        upstream_targets=None,
        routing_strategy="failover",
        dnssec_enabled=False,
        conditional_enabled=False,
        conditional_target=None,
        conditional_domain="lan",
        conditional_networks=None,
        custom_dot_sni="",
        bootstrap_ips=None,
    ):
        t0 = time.perf_counter()
        outbound_wire = self.prepare_outbound_wire(raw_wire, query_msg, dnssec_enabled=dnssec_enabled)

        if query_msg and query_msg.question:
            q0 = query_msg.question[0]
            qdom = q0.name.to_text().rstrip(".").lower()
            is_cond, cond_target, rev_ip = self.match_conditional_forwarding(
                domain=qdom,
                rdtype=q0.rdtype,
                conditional_enabled=conditional_enabled,
                conditional_target=conditional_target,
                conditional_domain=conditional_domain,
                conditional_networks=conditional_networks,
            )
            if is_cond and cond_target:
                try:
                    c_wire = await self.query_single_target(
                        cond_target,
                        outbound_wire,
                        is_tcp=is_tcp,
                        custom_dot_sni=custom_dot_sni,
                        bootstrap_ips=bootstrap_ips,
                    )
                    if c_wire and len(c_wire) >= 12:
                        self._record_latency((time.perf_counter() - t0) * 1000.0)
                        if rev_ip:
                            self.harvest_ptr_hostname(rev_ip, c_wire)
                        return self.patch_wire_txid(c_wire, raw_wire)
                except Exception as e:
                    logger.debug("Conditional forwarding to %s failed for %s: %s", cond_target["label"], qdom, e)

        targets = list(upstream_targets or [])
        if not targets:
            # Fail closed: an empty list means no upstream is allowed (the geofence rejected
            # them all). Never substitute a resolver or a weaker transport.
            self._record_servfail()
            self._record_event(
                "upstream_failure", "No upstream resolver is allowed; SERVFAIL returned", severity="ERROR",
                details={"upstreams": [], "error": "No allowed upstream. Check the upstream geofence settings."},
            )
            if query_msg is not None:
                fail = dns.message.make_response(query_msg)
                fail.set_rcode(dns.rcode.SERVFAIL)
                return fail.to_wire()
            return None

        if routing_strategy == "parallel" and len(targets) > 1:
            tasks = []
            for t in targets[:4]:
                tk = asyncio.create_task(
                    self.query_single_target(
                        t,
                        outbound_wire,
                        is_tcp=is_tcp,
                        custom_dot_sni=custom_dot_sni,
                        bootstrap_ips=bootstrap_ips,
                    )
                )
                tk.add_done_callback(lambda f: f.exception() if not f.cancelled() else None)
                tasks.append(tk)

            winner_wire = None
            pending = set(tasks)
            try:
                while pending:
                    done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                    for d_task in done:
                        try:
                            res = d_task.result()
                            if res and len(res) >= 12:
                                winner_wire = res
                                break
                        except (Exception, asyncio.CancelledError):
                            pass
                    if winner_wire is not None:
                        break
            finally:
                for p_task in pending:
                    p_task.cancel()
                    p_task.add_done_callback(lambda f: None if f.cancelled() else f.exception())

            if winner_wire is not None:
                self._record_latency((time.perf_counter() - t0) * 1000.0)
                return self.patch_wire_txid(winner_wire, raw_wire)

        last_err = None
        for idx, t in enumerate(targets):
            try:
                resp_wire = await self.query_single_target(
                    t,
                    outbound_wire,
                    is_tcp=is_tcp,
                    custom_dot_sni=custom_dot_sni,
                    bootstrap_ips=bootstrap_ips,
                )
                if resp_wire and len(resp_wire) >= 12:
                    self._record_latency((time.perf_counter() - t0) * 1000.0)
                    return self.patch_wire_txid(resp_wire, raw_wire)
            except Exception as e:
                last_err = e
                if idx == 0 and len(targets) > 1:
                    self._record_event(
                        "upstream_failover", "Primary upstream failed; falling back to the next resolver",
                        details={"primary": str(t.get("label") or "")[:120],
                                 "fallback": str(targets[1].get("label") or "")[:120],
                                 "error": str(e)[:240]},
                    )
                    logger.debug(
                        "Primary upstream %s timed out/failed (%s); failing over to %s",
                        t["label"],
                        e,
                        targets[1]["label"],
                    )

        self._record_servfail()
        self._record_event(
            "upstream_failure", "All configured upstream resolvers failed; SERVFAIL returned", severity="ERROR",
            details={"upstreams": [str(t.get("label") or "")[:120] for t in targets[:8]],
                     "error": str(last_err or "Unknown upstream error")[:240]},
        )
        logger.error("All upstream DNS servers failed (%s): %s", ", ".join(t["label"] for t in targets), last_err)
        if query_msg is not None:
            fail = dns.message.make_response(query_msg)
            fail.set_rcode(dns.rcode.SERVFAIL)
            return fail.to_wire()
        return None

    # ---- Synchronous Handshake & Latency Probe (`Verify Upstreams Now`) ----
    def probe_primary_upstream_sync(self, primary_t):
        if not primary_t:
            return
        t0 = time.perf_counter()
        q_msg = dns.message.make_query("cloudflare.com", dns.rdatatype.A)
        q_wire = q_msg.to_wire()
        proto = primary_t.get("proto", "udp")
        host = primary_t.get("host", "1.1.1.1")
        port = int(primary_t.get("port") or (853 if proto == "dot" else (443 if proto == "doh" else 53)))
        sni = primary_t.get("sni") or KNOWN_DOT_SNI_BY_IP.get(host.lower(), host)
        try:
            if proto == "dot":
                ssl_ctx = ssl.create_default_context()
                with socket.create_connection((host, port), timeout=2.5) as raw_sock:
                    with ssl_ctx.wrap_socket(raw_sock, server_hostname=sni) as tls_sock:
                        tls_sock.sendall(struct.pack("!H", len(q_wire)) + q_wire)
                        hdr = tls_sock.recv(2)
                        if len(hdr) == 2:
                            rlen, = struct.unpack("!H", hdr)
                            _ = tls_sock.recv(rlen)
                        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                        cipher_info = tls_sock.cipher() or ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
                        tls_ver = tls_sock.version() or cipher_info[1] or "TLSv1.3"
                        with self.tls_status_lock:
                            self.last_tls_status = {
                                "protocol": "dot",
                                "active_encrypted": True,
                                "verified": True,
                                "cipher": str(cipher_info[0]),
                                "tls_version": str(tls_ver),
                                "sni": sni,
                                "endpoint": primary_t.get("label") or f"tls://{host}:{port}",
                                "latency_ms": elapsed_ms,
                                "last_ok_ts": time.time(),
                                "last_error": "",
                            }
            elif proto == "doh":
                url = primary_t.get("url") or f"https://{host}/dns-query"
                _ = self.sync_doh_post(url, q_wire, timeout=2.5)
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                with self.tls_status_lock:
                    self.last_tls_status = {
                        "protocol": "doh",
                        "active_encrypted": True,
                        "verified": True,
                        "cipher": "HTTPS / RFC 8484 Wireformat",
                        "tls_version": "TLSv1.3 (HTTPS)",
                        "sni": host,
                        "endpoint": url,
                        "latency_ms": elapsed_ms,
                        "last_ok_ts": time.time(),
                        "last_error": "",
                    }
            else:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as usock:
                    usock.settimeout(1.8)
                    usock.sendto(q_wire, (host, port))
                    _ = usock.recvfrom(2048)
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                with self.tls_status_lock:
                    self.last_tls_status = {
                        "protocol": "udp",
                        "active_encrypted": False,
                        "verified": True,
                        "cipher": "Plaintext UDP/TCP (Port 53)",
                        "tls_version": "None",
                        "sni": "",
                        "endpoint": primary_t.get("label") or f"{host}:{port}",
                        "latency_ms": elapsed_ms,
                        "last_ok_ts": time.time(),
                        "last_error": "",
                    }
            self._record_latency(elapsed_ms)
        except Exception as e:
            with self.tls_status_lock:
                self.last_tls_status["last_error"] = str(e)
                self.last_tls_status["verified"] = False
