"""Collect a LABELLED training dataset from the live Faucet/Gauge pipeline.

Run inside the ml-bridge container:
    docker exec ddos-ml-bridge python -m integration.collect_dataset --out /app/data/FlowStatsfile_v2.csv

The label comes from /app/data/label_state.json, written by scripts/gen_dataset.py:
    {"mode": "skip|benign|attack", "round": 3, "phase_id": 7, "phase_start": <epoch>,
     "attack_type": "udp_flood", "attackers": [["s6", 2]], "victim": "10.0.0.1"}
One row per host ingress port ('vlan' table). A row is labelled 1 when the port
belongs to an attacker while an attack is running.

Label-quality rules (REVIEW_AND_IMPROVEMENT_PLAN.md, C1/C2):
* a row is written only when its measurement window [prev_poll, now] lies
  completely inside ONE phase (same phase_id at both ends, phase started before
  the window) -> no benign/attack mixing at phase boundaries;
* stale rows (no new Gauge sample since the last poll) and first sightings are dropped;
* an attacker port whose rate is below --min-attack-pps is NOT labelled 1 (the
  attack did not really run there); it is dropped and counted as a warning.
"""
import argparse, asyncio, csv, json, os, time
from ml_service.faucet_client import FaucetClient
from ml_service.features import flows_to_rows

FIELDS = ['timestamp', 'datapath_id', 'flow_id', 'switch', 'in_port', 'ip_dst', 'tp_src', 'tp_dst',
          'ip_proto', 'icmp_code', 'icmp_type', 'packet_count', 'byte_count',
          'packet_count_per_second', 'byte_count_per_second', 'avg_packet_size',
          'interval_sec', 'round', 'phase_id', 'mode', 'attack_type', 'label']


def read_state(path):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return {"mode": "skip"}


def open_writer(path):
    """Append to `path`; refuse to mix with a file that has another header."""
    if os.path.exists(path) and os.path.getsize(path) > 0:
        with open(path, newline='') as f:
            header = next(csv.reader(f), [])
        if header != FIELDS:
            raise SystemExit(f"{path} has a different header (old schema?). "
                             f"Use a new --out file, e.g. data/FlowStatsfile_v2.csv")
        new_file = False
    else:
        new_file = True
    f = open(path, 'a', newline='')
    w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction='ignore')
    if new_file:
        w.writeheader()
    return f, w


def label_rows(rows, sw, st, prev_st, window_start, min_attack_pps, counters):
    """Yield labelled rows that pass the quality rules. Pure function (testable)."""
    mode = st.get('mode')
    if mode not in ('benign', 'attack'):
        return
    same_phase = (prev_st is not None and prev_st.get('phase_id') == st.get('phase_id')
                  and st.get('phase_start', float('inf')) <= window_start)
    if not same_phase:
        counters['dropped_boundary'] += sum(1 for r in rows if ':vlan:' in r['flow_id'])
        return
    atk = {(s, int(p)) for s, p in st.get('attackers', [])} if mode == 'attack' else set()
    for r in rows:
        if ':vlan:' not in r['flow_id']:
            continue                      # ACL counters are only used to find the victim IP
        if r.get('first_seen') or r.get('stale'):
            counters['dropped_stale'] += 1
            continue
        is_att = (sw, int(r['in_port'])) in atk
        if is_att and r['packet_count_per_second'] < min_attack_pps:
            counters['dropped_silent_attacker'] += 1
            continue
        r.update(label=int(is_att), round=st.get('round', ''), phase_id=st.get('phase_id', ''),
                 mode=mode, attack_type=st.get('attack_type', '') if mode == 'attack' else '')
        yield r


async def main(a):
    client = FaucetClient()
    last = {}
    f, w = open_writer(a.out)
    counters = {'written_0': 0, 'written_1': 0, 'dropped_boundary': 0,
                'dropped_stale': 0, 'dropped_silent_attacker': 0}
    prev_t, prev_st = None, None
    end = time.time() + a.duration
    try:
        while time.time() < end:
            t0 = time.time()
            flows = await client.get_flow_stats()
            st = read_state(a.state)
            elapsed = a.interval if prev_t is None else t0 - prev_t
            window_start = prev_t if prev_t is not None else t0
            by_sw = {}
            for fl in flows:
                by_sw.setdefault(fl.switch_id, []).append(fl)
            n = 0
            for sw, fls in by_sw.items():
                rows, _ = flows_to_rows(sw, fls, last.setdefault(sw, {}), elapsed)
                for r in label_rows(rows, sw, st, prev_st, window_start, a.min_attack_pps, counters):
                    w.writerow(r); n += 1
                    counters[f"written_{r['label']}"] += 1
            f.flush()
            print(f"{time.strftime('%X')} mode={st.get('mode')} phase={st.get('phase_id')} "
                  f"rows={n} totals={counters}", flush=True)
            prev_t, prev_st = t0, st
            await asyncio.sleep(max(0, a.interval - (time.time() - t0)))
    finally:
        f.close()
        await client.close()
        print(f"final: {counters}", flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--out', default='/app/data/FlowStatsfile_v2.csv')
    p.add_argument('--state', default='/app/data/label_state.json')
    p.add_argument('--interval', type=float, default=5)
    p.add_argument('--duration', type=float, default=3600)
    p.add_argument('--min-attack-pps', type=float, default=50.0,
                   help='attacker rows below this rate are dropped, not labelled 1')
    asyncio.run(main(p.parse_args()))
