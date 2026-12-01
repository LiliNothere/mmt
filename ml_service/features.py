"""Shared feature extraction used by the live bridge and the dataset collector,
so that training and inference see exactly the same feature definition."""
from typing import Dict, List, Optional, Tuple

# Largest Ethernet frame we expect (1500 MTU + 14 header + 4 VLAN tag).
# A larger byte/packet ratio means the two counters came from different
# intervals, so the value is clipped instead of fed to the model.
MAX_FRAME_BYTES = 1518.0


def flows_to_rows(switch_id: str, flows: list, last_stats: Dict[str, dict],
                  elapsed: float) -> Tuple[List[dict], Optional[str]]:
    """Turn FlowStat objects into feature rows (rates from counter deltas).

    Rates use the Gauge sample timestamps (``FlowStat.timestamp``) when both the
    current and the previous sample have one; ``elapsed`` is only a fallback.

    Each row carries ``stale=True`` when no new Gauge sample arrived since the
    previous poll: its rates are carried over from the last valid interval
    instead of dropping to 0 (which used to look like "no traffic").

    Mutates ``last_stats`` (counter snapshot for the next poll).
    Returns (rows, top_victim_ip) where top_victim_ip is the destination IP of the
    ACL counter with the highest packet rate.
    """
    rows: List[dict] = []
    top_rate, top_ip = -1.0, None
    dpid = int(switch_id.lstrip('s')) if switch_id.startswith('s') and switch_id[1:].isdigit() else 0
    for f in flows:
        prev = last_stats.get(f.flow_id)
        ts = float(getattr(f, 'timestamp', 0) or 0)
        stale = False
        if prev is None:
            d_pkts = d_bytes = 0          # first sighting: no rate yet
            pps = bps = 0.0
            dt = 0.0
        else:
            dt = (ts - prev['ts']) if (ts and prev.get('ts')) else elapsed
            if dt <= 0:
                # Same Gauge sample as last poll: keep the previous rates
                stale = True
                pps, bps = prev.get('pps', 0.0), prev.get('bps', 0.0)
                d_pkts, d_bytes = prev.get('d_pkts', 0), prev.get('d_bytes', 0)
            else:
                d_pkts = max(0, f.packet_count - prev['packet_count'])
                d_bytes = max(0, f.byte_count - prev['byte_count'])
                pps, bps = d_pkts / dt, d_bytes / dt

        if not stale:
            last_stats[f.flow_id] = {
                'packet_count': f.packet_count, 'byte_count': f.byte_count, 'ts': ts,
                'pps': pps, 'bps': bps, 'd_pkts': d_pkts, 'd_bytes': d_bytes,
            }

        if f.ipv4_dst not in ('0.0.0.0', '') and pps >= top_rate:
            top_rate, top_ip = pps, f.ipv4_dst

        avg_size = (d_bytes / d_pkts) if d_pkts else 0.0
        rows.append({
            'timestamp': ts or f.timestamp, 'datapath_id': dpid, 'flow_id': f.flow_id,
            'switch': switch_id, 'in_port': f.in_port, 'ip_dst': f.ipv4_dst,
            'tp_src': f.tcp_src or f.udp_src or 0,
            'tp_dst': f.tcp_dst or f.udp_dst or 0,
            'ip_proto': f.ip_proto,
            'icmp_code': f.icmpv4_code or 0, 'icmp_type': f.icmpv4_type or 0,
            'packet_count': f.packet_count, 'byte_count': f.byte_count,
            'packet_count_per_second': pps, 'byte_count_per_second': bps,
            'avg_packet_size': min(max(avg_size, 0.0), MAX_FRAME_BYTES),
            'interval_sec': dt, 'stale': stale, 'first_seen': prev is None,
        })
    return rows, top_ip
