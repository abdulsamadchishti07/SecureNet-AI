"""Packet sources: a pcap/pcapng file, or live Scapy capture on an interface."""

import logging
import queue
from queue import Full
import select
import sys
import threading
import time

from scapy.config import conf
from scapy.sendrecv import AsyncSniffer
from scapy.utils import PcapReader

# ponytail: Scapy defaults conf.bufsize to 64 KB, dropping ~90% of burst packets on Linux PF_PACKET.
LIVE_CAPTURE_BUFSIZE = 8 * 1024 * 1024
LIVE_PACKET_CAPACITY = 16384
_SCAPY_ASYNC_SNIFFER = AsyncSniffer
LOG = logging.getLogger(__name__)


def _drain_live_packets(packets, is_alive, get_error, stop_capture):
    dropped = reported = 0
    next_report = 0.0
    try:
        while True:
            try:
                queued_at, packet, total_dropped = packets.get(timeout=0.05)
                dropped = max(dropped, total_dropped)
            except queue.Empty:
                if not is_alive():
                    err = get_error()
                    if err is not None:
                        raise err
                    raise RuntimeError("Packet capture stopped")
                yield None
                continue
            if dropped != reported:
                now = time.monotonic()
                if now >= next_report:
                    LOG.warning("Live capture queue overflow: dropped=%d capacity=%d lag_seconds=%.3f",
                                dropped, LIVE_PACKET_CAPACITY, now - queued_at)
                    reported = dropped
                    next_report = now + 5
            yield packet
    finally:
        stop_capture()
        if dropped != reported:
            LOG.warning("Live capture queue closed: dropped=%d capacity=%d", dropped, LIVE_PACKET_CAPACITY)


def start_capture(iface=None, pcap=None, bpf=None):
    """Yield packets; live capture also yields None while idle so flows can expire."""
    if pcap:
        with PcapReader(pcap) as reader:
            yield from reader
        return
    if conf.bufsize < LIVE_CAPTURE_BUFSIZE:
        conf.bufsize = LIVE_CAPTURE_BUFSIZE
    if iface and iface not in conf.ifaces:
        conf.ifaces.reload()
    packets = queue.Queue(maxsize=LIVE_PACKET_CAPACITY)
    dropped = 0

    def enqueue(packet):
        nonlocal dropped
        try:
            packets.put_nowait((time.monotonic(), packet, dropped))
        except Full:
            # Keep draining the OS socket so kernel drops don't compound user lag.
            dropped += 1

    # On Linux live interfaces, read raw frames from L2listen directly to skip heavy Scapy dissection.
    if sys.platform == "linux" and iface and AsyncSniffer is _SCAPY_ASYNC_SNIFFER:
        sock = conf.L2listen(iface=iface, filter=bpf)
        stop_event = threading.Event()
        reader_error = [None]

        def reader_loop():
            try:
                fd = sock.fileno()
                while not stop_event.is_set():
                    readable, _, _ = select.select([fd], (), (), 0.05)
                    if not readable:
                        continue
                    while not stop_event.is_set():
                        try:
                            cls, raw, ts = sock.recv_raw(65535)
                        except BlockingIOError:
                            break
                        if raw is not None:
                            enqueue((cls.__name__ if cls is not None else "Raw", raw, ts if ts is not None else time.time()))
            except Exception as exc:
                if not stop_event.is_set():
                    reader_error[0] = exc

        thread = threading.Thread(target=reader_loop, name="securenet-raw-capture", daemon=True)
        thread.start()

        def stop_raw():
            stop_event.set()
            thread.join(timeout=1.5)
            try:
                sock.close()
            except Exception:
                pass

        yield from _drain_live_packets(packets, thread.is_alive, lambda: reader_error[0], stop_raw)
        return

    sniffer = AsyncSniffer(iface=iface, filter=bpf, prn=enqueue, store=False)
    sniffer.start()
    yield from _drain_live_packets(
        packets,
        lambda: sniffer.thread.is_alive(),
        lambda: (sniffer.join(), None)[1],
        lambda: sniffer.stop() if sniffer.running else None,
    )
