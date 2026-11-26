"""Packet sources: a pcap/pcapng file, or live Scapy capture on an interface."""

import logging
import queue
from queue import Full
import time

from scapy.config import conf
from scapy.sendrecv import AsyncSniffer
from scapy.utils import PcapReader

# ponytail: Scapy defaults conf.bufsize to 64 KB, dropping ~90% of burst packets on Linux PF_PACKET.
LIVE_CAPTURE_BUFSIZE = 4 * 1024 * 1024
LIVE_PACKET_CAPACITY = 4096
LOG = logging.getLogger(__name__)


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
    dropped = reported = 0
    next_report = 0.0

    def enqueue(packet):
        nonlocal dropped
        try:
            packets.put_nowait((time.monotonic(), packet))
        except Full:
            # Scapy calls this on its capture thread. Keep draining the socket.
            dropped += 1

    sniffer = AsyncSniffer(iface=iface, filter=bpf, prn=enqueue, store=False)
    sniffer.start()
    try:
        while True:
            try:
                queued_at, packet = packets.get(timeout=0.2)
            except queue.Empty:
                if not sniffer.thread.is_alive():
                    sniffer.join()  # re-raises the capture error (e.g. permission denied)
                    raise RuntimeError("Packet capture stopped")
                yield None
                continue
            total_dropped = dropped
            if total_dropped != reported:
                now = time.monotonic()
                if now >= next_report:
                    LOG.warning("Live capture queue overflow: dropped=%d capacity=%d lag_seconds=%.3f",
                                total_dropped, LIVE_PACKET_CAPACITY, now - queued_at)
                    reported = total_dropped
                    next_report = now + 5
            yield packet
    finally:
        if sniffer.running:
            sniffer.stop()
        if dropped != reported:
            LOG.warning("Live capture queue closed: dropped=%d capacity=%d", dropped, LIVE_PACKET_CAPACITY)
