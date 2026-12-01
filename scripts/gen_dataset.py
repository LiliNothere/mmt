#!/usr/bin/env python3
"""Generate labelled traffic in Mininet for integration/collect_dataset.py.

Usage: sudo python3 scripts/gen_dataset.py [rounds] [--attack-sec N] [--benign-sec N] [--seed N]
Needs the docker stack up and the collector running in the ml-bridge container.

Writes data/label_state.json, read by the collector:
    {"mode": "skip|benign|attack", "round": 3, "phase_id": 7, "phase_start": <epoch>,
     "attack_type": "udp_flood", "attackers": [["s6", 2]], "victim": "10.0.0.1"}

Fixes vs. v1 (see REVIEW_AND_IMPROVEMENT_PLAN.md, G1-G5):
* every iperf3 client gets its OWN server port: one `iperf3 -s` serves only one
  client at a time, so the 2nd attacker used to send nothing yet was labelled 1;
* several attack types (UDP/SYN/ICMP floods, small/large packets, low/high rate)
  and heavier benign traffic (TCP bulk, HTTP, ping), benign also during attacks;
* attack processes are checked to be alive BEFORE the phase is labelled 'attack',
  failed attackers are dropped from the label; logs go to /tmp/gen_dataset/.
"""
import argparse, json, os, random, subprocess, sys, time

# Mininet's Node.popen() reads os.environ['SHELL'] and raises KeyError when it is
# missing (e.g. when the script is launched through nsenter/docker exec, which
# does not export a login shell environment).
os.environ.setdefault('SHELL', '/bin/bash')

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'mininet'))
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController
from mininet.link import TCLink
from mininet.log import setLogLevel
import mininet_topology as mt

STATE = os.path.join(ROOT, 'data', 'label_state.json')
LOG_DIR = '/tmp/gen_dataset'
HOSTS = [f'h{i}' for i in range(1, 19)]
# Victims run servers; every other host can be an attacker or a benign client
# One server ("victim") per VLAN/subnet. Inter-VLAN routing does NOT work in this
# Faucet setup (see README "Known limitation"), so clients only talk to the
# victim of their own subnet. VLAN 100 (10.0.0.0/24: h1-h3, h16-h18) has the most
# hosts and is the main attack target.
VICTIMS = {'h1': '10.0.0.1', 'h4': '10.0.1.1', 'h7': '10.0.2.1',
           'h10': '10.0.3.1', 'h13': '10.0.4.1'}
VICTIM_WEIGHTS = {'h1': 4, 'h4': 1, 'h7': 1, 'h10': 1, 'h13': 1}
SUBNET_VICTIM = {ip.rsplit('.', 1)[0]: v for v, ip in VICTIMS.items()}
SERVER_PORTS = range(5201, 5221)   # one iperf3 server per concurrent client
GAP_SEC = 12                       # 'skip' gap between phases (> collector poll interval)
_phase_id = 0


def loc(host):
    """hN -> (switch, port), same mapping as mininet_topology.DDoSTopo."""
    i = int(host[1:]) - 1
    return f's{i // 3 + 1}', i % 3 + 1


def set_state(mode, **kw):
    global _phase_id
    _phase_id += 1
    state = dict(mode=mode, phase_id=_phase_id, phase_start=time.time(), **kw)
    tmp = STATE + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(state, f)
    os.replace(tmp, STATE)   # atomic: the collector never reads a half-written file


def cleanup_stale_topology():
    """Remove any leftover Mininet topology (same bridge names s1..s6)."""
    try:
        subprocess.run(['mn', '-c'], check=False, timeout=60)
    except (OSError, subprocess.SubprocessError) as err:
        print(f'warning: could not clean up stale Mininet topology: {err}', flush=True)


class PortPool:
    """Hands out distinct iperf3 server ports per victim."""
    def __init__(self):
        self.free = {v: list(SERVER_PORTS) for v in VICTIMS}

    def take(self, victim):
        return self.free[victim].pop(0)

    def reset(self):
        self.__init__()


def start(host, cmd, tag):
    """Start cmd on host in background, output to a log file. Returns the Popen."""
    log = f'{LOG_DIR}/{tag}.log'
    return host.popen(f'{cmd} > {log} 2>&1', shell=True)


def alive(procs, wait=3.0):
    """Return the subset of (name, proc, log) still running after `wait` s."""
    time.sleep(wait)
    ok = []
    for name, p, tag in procs:
        if p.poll() is None:
            ok.append(name)
        else:
            try:
                with open(f'{LOG_DIR}/{tag}.log') as f:
                    err = f.read().strip().splitlines()[-1:]
            except OSError:
                err = []
            print(f'  ! {name} exited early ({tag}): {err}', flush=True)
    return ok


def stop_all(net):
    # Mininet hosts share the PID namespace: one pkill reaches every host.
    net.hosts[0].cmd('pkill -f "iperf3 -c" ; pkill hping3 ; pkill -x ping ; pkill -f wget_loop')


def restart_servers(net):
    """(Re)start one iperf3 server per port on every victim. A server whose client
    was killed mid-test can stay 'busy', so they are restarted before each phase.
    Kill ONCE first (shared PID namespace), then start on each victim."""
    net.hosts[0].cmd('pkill -f "iperf3 -s"'); time.sleep(0.5)
    for v in VICTIMS:
        h = net.get(v)
        for p in SERVER_PORTS:
            h.cmd(f'iperf3 -s -p {p} -D')


# ---- attack generators: return (cmd, needs_iperf_port) -----------------------
def attack_cmd(kind, vip, port, dur, has_hping):
    if kind == 'udp_flood':          # high rate, large packets
        return f'iperf3 -c {vip} -p {port} -u -b {random.choice([30, 50, 80])}M -l 1400 -t {dur}'
    if kind == 'udp_small':          # many small packets
        return f'iperf3 -c {vip} -p {port} -u -b {random.choice([10, 20])}M -l 64 -t {dur}'
    if kind == 'udp_lowrate':        # harder: close to heavy benign traffic
        return f'iperf3 -c {vip} -p {port} -u -b {random.choice([5, 8, 12])}M -l {random.choice([512, 1000])} -t {dur}'
    if kind == 'syn_flood' and has_hping:
        rate = random.choice(['u100', 'u300', 'u1000'])   # 10k / 3.3k / 1k pps
        return f'timeout {dur} hping3 -S -p 80 -i {rate} {vip}'
    if kind == 'icmp_flood' and has_hping:
        return f'timeout {dur} hping3 --icmp -i {random.choice(["u200", "u1000"])} -d {random.choice([64, 1000])} {vip}'
    # hping3 missing -> fall back to a UDP flood
    return attack_cmd('udp_flood', vip, port, dur, has_hping)


ATTACK_TYPES = ['udp_flood', 'udp_small', 'udp_lowrate', 'syn_flood', 'icmp_flood']


def start_benign(net, clients, pool, dur, rnd, ph):
    """Mixed legit traffic; returns list of (name, proc, tag)."""
    procs = []
    for name in clients:
        h = net.get(name)
        victim = SUBNET_VICTIM[net.get(name).IP().rsplit('.', 1)[0]]
        vip = VICTIMS[victim]
        kind = random.choice(['tcp_bulk', 'tcp_light', 'http', 'ping'])
        tag = f'r{rnd}_{ph}_{name}_{kind}'
        if kind == 'tcp_bulk':       # legit but heavy (backup/download)
            cmd = f'iperf3 -c {vip} -p {pool.take(victim)} -t {dur} -b {random.choice([5, 8, 20])}M'
        elif kind == 'tcp_light':
            cmd = f'iperf3 -c {vip} -p {pool.take(victim)} -t {dur} -b {random.choice([1, 2, 4])}M -l 1000'
        elif kind == 'http':
            # Single quotes: the outer popen shell must not expand anything here
            # (v1 used "..." and the outer shell expanded $end to '' -> loop died).
            cmd = (f"timeout {dur} sh -c 'while :; do wget -q -O /dev/null http://{vip}:8000/; "
                   f"sleep 0.{random.randint(1, 9)}; done' wget_loop")
        else:
            cmd = f'ping -c {dur * 2} -i 0.5 {vip}'
        procs.append((name, start(h, cmd, tag), tag))
    return procs


def main(a):
    random.seed(a.seed)
    setLogLevel('error')
    os.makedirs(LOG_DIR, exist_ok=True)
    cleanup_stale_topology()
    has_hping = subprocess.run(['which', 'hping3'], capture_output=True).returncode == 0
    if not has_hping:
        print('warning: hping3 not installed -> SYN/ICMP floods fall back to UDP floods', flush=True)

    net = Mininet(topo=mt.DDoSTopo(), switch=OVSSwitch, controller=None, link=TCLink,
                  autoSetMacs=True, autoStaticArp=True)
    net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6653)
    net.addController('c1', controller=RemoteController, ip='127.0.0.1', port=6654)
    net.start(); mt.add_default_routes(net)
    set_state('skip'); time.sleep(12)
    net.pingAll(timeout=1)

    restart_servers(net)                    # one iperf3 server PER port (G1)
    for v in VICTIMS:
        net.get(v).cmd('python3 -m http.server 8000 >/dev/null 2>&1 &')

    pool = PortPool()
    others = [h for h in HOSTS if h not in VICTIMS]
    peers = {v: [h for h in others if SUBNET_VICTIM[net.get(h).IP().rsplit('.', 1)[0]] == v]
             for v in VICTIMS}
    stats = {'attack_phases': 0, 'attackers_failed': 0}
    try:
        for r in range(a.rounds):
            pool.reset(); restart_servers(net)
            # --- benign phase -------------------------------------------------
            set_state('skip', round=r); time.sleep(GAP_SEC)
            clients = random.sample(others, random.randint(3, 6))
            procs = start_benign(net, clients, pool, a.benign_sec, r, 'b')
            alive(procs)
            set_state('benign', round=r)
            time.sleep(a.benign_sec - 3)
            set_state('skip', round=r); stop_all(net); time.sleep(GAP_SEC)

            # --- attack phase (with background benign traffic) ----------------
            pool.reset(); restart_servers(net)
            kind = random.choice(ATTACK_TYPES)
            victim = random.choices(list(VICTIM_WEIGHTS), weights=list(VICTIM_WEIGHTS.values()))[0]
            vip = VICTIMS[victim]
            atk = random.sample(peers[victim], random.randint(1, min(4, len(peers[victim]))))
            bg = random.sample([h for h in others if h not in atk], random.randint(2, 4))
            bg_procs = start_benign(net, bg, pool, a.attack_sec + 5, r, 'a')
            atk_procs = []
            for name in atk:
                cmd = attack_cmd(kind, vip, pool.take(victim), a.attack_sec + 5, has_hping)
                tag = f'r{r}_atk_{name}_{kind}'
                atk_procs.append((name, start(net.get(name), cmd, tag), tag))
            ok = alive(atk_procs)                # G5: label only what really runs
            stats['attackers_failed'] += len(atk) - len(ok)
            if ok:
                set_state('attack', round=r, attack_type=kind, victim=vip,
                          attackers=[list(loc(n)) for n in ok])
                stats['attack_phases'] += 1
                time.sleep(a.attack_sec)
            set_state('skip', round=r); stop_all(net)
            print(f'round {r}: type={kind} victim={vip} attackers={ok} '
                  f'(failed={sorted(set(atk) - set(ok))}) benign={clients}/{bg}', flush=True)
    finally:
        set_state('skip')
        stop_all(net)
        net.stop()
        print(f'done: {stats}', flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('rounds', nargs='?', type=int, default=30)
    p.add_argument('--attack-sec', type=int, default=60)
    p.add_argument('--benign-sec', type=int, default=60)
    p.add_argument('--seed', type=int, default=None)
    main(p.parse_args())
