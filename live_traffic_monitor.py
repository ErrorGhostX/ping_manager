#!/usr/bin/env python3
"""
Live Traffic & Resource Monitor (live_traffic_monitor.py)
--------------------------------------------------------
Real-time console dashboard for Proxmox VE (192.168.1.103),
specifically tracking:
 - Crafty (CT 511) & Minecraft upload/download bandwidth & Java CPU/RAM
 - NPMplus (CT 103) & OPNsense (VM 104) throughput
 - Active network sockets and connections (who is communicating)

Usage:
  python live_traffic_monitor.py          # Continuous live dashboard (Ctrl+C to quit)
  python live_traffic_monitor.py --once   # Single snapshot
  python live_traffic_monitor.py --rate 1 # Refresh rate in seconds (default: 1.5s)
"""

import sys
import os
import time
import argparse
import paramiko

from env_config import get_env

# Windows UTF-8 console output setup
if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

PROXMOX_HOST = get_env('PROXMOX_HOST', '192.168.1.103')
PROXMOX_USER = get_env('PROXMOX_USER', 'root')
PROXMOX_PASS = get_env('PROXMOX_PASS', '')

# Map interface names to meaningful labels
INTERFACES = [
    ("CT 511 (Crafty / Minecraft)", "veth511i0", "🎮 Game & Controller"),
    ("CT 103 (NPMplus Proxy)",      "veth103i0", "🌐 Web Reverse Proxy"),
    ("VM 104 (OPNsense WAN)",       "tap104i1",  "🛡️ Firewall WAN"),
    ("VM 104 (OPNsense LAN)",       "tap104i0",  "🛡️ Firewall LAN"),
    ("CT 100 (WireGuard VPN 1)",    "veth100i0", "🔒 VPN Tunnel 1"),
    ("CT 101 (WireGuard VPN 2)",    "veth101i0", "🔒 VPN Tunnel 2"),
    ("Physical NIC (Host WAN)",     "enp6s0",    "🔌 Physical Wire to Router"),
]

REMOTE_PROBE_SCRIPT = """
import time
import subprocess
import os

def read_net_dev():
    res = {}
    try:
        with open('/proc/net/dev') as f:
            for line in f.readlines()[2:]:
                if ':' in line:
                    iface, rest = line.split(':')
                    parts = rest.split()
                    res[iface.strip()] = (int(parts[0]), int(parts[8]))
    except Exception:
        pass
    return res

t0 = time.time()
d0 = read_net_dev()
time.sleep(1.0)
t1 = time.time()
d1 = read_net_dev()
dt = max(0.001, t1 - t0)

rates = {}
for iface in d0:
    if iface in d1:
        rx_rate = (d1[iface][0] - d0[iface][0]) / dt / 1024.0  # KB/s
        tx_rate = (d1[iface][1] - d0[iface][1]) / dt / 1024.0  # KB/s
        rates[iface] = (round(rx_rate, 2), round(tx_rate, 2))

# Host Uptime & CPU load
try:
    with open('/proc/loadavg') as f:
        load = f.read().strip().split()[:3]
except Exception:
    load = ['?', '?', '?']

# Memory
try:
    with open('/proc/meminfo') as f:
        meminfo = f.read()
    mem_total = 0
    mem_avail = 0
    for l in meminfo.split('\\n'):
        if l.startswith('MemTotal:'):
            mem_total = int(l.split()[1]) // 1024
        elif l.startswith('MemAvailable:'):
            mem_avail = int(l.split()[1]) // 1024
    mem_used = mem_total - mem_avail
except Exception:
    mem_total, mem_used = 0, 0

# Crafty processes (Java, Python)
crafty_procs = []
try:
    out = subprocess.check_output("pct exec 511 -- ps -eo pid,user,%cpu,%mem,comm,args --sort=-%cpu", shell=True, text=True, timeout=2)
    for l in out.strip().split('\\n')[1:6]:
        parts = l.split()
        if len(parts) >= 5 and parts[4] in ['java', 'python3', 'python', 'crafty']:
            crafty_procs.append({
                'pid': parts[0],
                'user': parts[1],
                'cpu': parts[2],
                'mem': parts[3],
                'comm': parts[4],
                'args': ' '.join(parts[5:])[:40]
            })
except Exception:
    pass

# Active Crafty Connections (ports 8443, 25565)
crafty_conns = []
try:
    out = subprocess.check_output("pct exec 511 -- ss -nt '( sport = :8443 or sport = :25565 )'", shell=True, text=True, timeout=2)
    for l in out.strip().split('\\n')[1:]:
        parts = l.split()
        if len(parts) >= 5:
            crafty_conns.append({
                'state': parts[0],
                'local': parts[3],
                'peer': parts[4]
            })
except Exception:
    pass

# Active NPM Connections (ports 443, 80, 81)
npm_conns = []
try:
    out = subprocess.check_output("pct exec 103 -- netstat -nt 2>/dev/null", shell=True, text=True, timeout=2)
    for l in out.strip().split('\\n'):
        if any(f':{p}' in l for p in ['443', '80', '81']) and 'ESTABLISHED' in l:
            parts = l.split()
            if len(parts) >= 6:
                npm_conns.append({
                    'local': parts[3],
                    'peer': parts[4]
                })
except Exception:
    pass

import json
print(json.dumps({
    'load': load,
    'mem': {'total': mem_total, 'used': mem_used},
    'rates': rates,
    'crafty_procs': crafty_procs,
    'crafty_conns': crafty_conns,
    'npm_conns': npm_conns
}))
"""

def format_speed(kb_s):
    if kb_s >= 1024.0:
        return f"{kb_s / 1024.0:6.2f} MB/s"
    return f"{kb_s:6.1f} KB/s"

def make_bar(kb_s, max_kb_s=2048.0, length=12):
    ratio = min(1.0, kb_s / max_kb_s)
    filled = int(ratio * length)
    return "█" * filled + "░" * (length - filled)

def render_dashboard(data):
    # Header
    load_str = " ".join(data.get('load', ['?']))
    mem = data.get('mem', {})
    mem_used = mem.get('used', 0)
    mem_total = mem.get('total', 1)
    mem_pct = (mem_used / mem_total * 100) if mem_total else 0
    now_str = time.strftime('%Y-%m-%d %H:%M:%S')

    lines = []
    lines.append("╔" + "═" * 78 + "╗")
    lines.append(f"║ 📊 EGX.SU LIVE INFRASTRUCTURE & TRAFFIC MONITOR          {now_str} ║")
    lines.append(f"║ Host CPU Load: {load_str:<12} | RAM: {mem_used} / {mem_total} MB ({mem_pct:.1f}%)" + " " * (76 - len(f"║ Host CPU Load: {load_str:<12} | RAM: {mem_used} / {mem_total} MB ({mem_pct:.1f}%)")) + "║")
    lines.append("╠" + "═" * 78 + "╣")

    # Section 1: Bandwidth
    lines.append("║ 🚀 РАСПРЕДЕЛЕНИЕ ТРАФИКА В МОМЕНТЕ (RX = Загрузка / TX = Выгрузка)          ║")
    lines.append("╟" + "─" * 78 + "╢")
    lines.append("║  СЕРВИС / ИНТЕРФЕЙС            │     RX (Входящий)    │    TX (Исходящий)    ║")
    lines.append("╟" + "─" * 32 + "┼" + "─" * 22 + "┼" + "─" * 22 + "╢")

    rates = data.get('rates', {})
    for label, iface, desc in INTERFACES:
        rx_kbs, tx_kbs = rates.get(iface, (0.0, 0.0))
        rx_str = format_speed(rx_kbs)
        tx_str = format_speed(tx_kbs)
        rx_bar = make_bar(rx_kbs, max_kb_s=1024)
        tx_bar = make_bar(tx_kbs, max_kb_s=1024)
        lines.append(f"║  {label:<30}│ {rx_str:>9} {rx_bar} │ {tx_str:>9} {tx_bar} ║")

    lines.append("╠" + "═" * 78 + "╣")

    # Section 2: Crafty / Minecraft Status
    lines.append("║ 🎮 CRAFTY & MINECRAFT (CT 511) - ПРОЦЕССОР И ПАМЯТЬ                         ║")
    lines.append("╟" + "─" * 78 + "╢")
    crafty_procs = data.get('crafty_procs', [])
    if crafty_procs:
        lines.append("║   PID    USER      %CPU   %MEM   ПРОЦЕСС   АРГУМЕНТЫ                         ║")
        for p in crafty_procs:
            pid = p.get('pid', '')
            user = p.get('user', '')
            cpu = p.get('cpu', '0.0')
            mem = p.get('mem', '0.0')
            comm = p.get('comm', '')
            args = p.get('args', '')
            lines.append(f"║  {pid:>5}  {user:<8}  {cpu:>5}%  {mem:>5}%  {comm:<8}  {args:<32} ║")
    else:
        lines.append("║  [!] Нет активных процессов Minecraft/Crafty (сервер выключен)              ║")

    lines.append("╠" + "═" * 78 + "╣")

    # Section 3: Active Connections & Flows
    lines.append("║ 🌐 АКТИВНЫЕ ПОТОКИ И ПОДКЛЮЧЕНИЯ В МОМЕНТЕ                                  ║")
    lines.append("╟" + "─" * 78 + "╢")

    crafty_conns = data.get('crafty_conns', [])
    npm_conns = data.get('npm_conns', [])

    lines.append(f"║  ► Crafty (Панель 8443 / MC 25565): {len(crafty_conns)} активных сессий" + " " * (76 - len(f"║  ► Crafty (Панель 8443 / MC 25565): {len(crafty_conns)} активных сессий")) + "║")
    for c in crafty_conns[:5]:
        local = c.get('local', '')
        peer = c.get('peer', '')
        port = "Web 8443" if ":8443" in local else "Minecraft 25565"
        lines.append(f"║     • [{port:<15}] {peer:<22} <───> {local:<18} ║")

    lines.append(f"║  ► NPMplus (Входящий Web 443/80/81): {len(npm_conns)} активных клиентов" + " " * (76 - len(f"║  ► NPMplus (Входящий Web 443/80/81): {len(npm_conns)} активных клиентов")) + "║")
    for c in npm_conns[:5]:
        local = c.get('local', '')
        peer = c.get('peer', '')
        port = "HTTPS 443" if ":443" in local else ("Web 80" if ":80" in local else "GUI 81")
        lines.append(f"║     • [{port:<15}] {peer:<22} <───> {local:<18} ║")

    if not crafty_conns and not npm_conns:
        lines.append("║     (Нет активных внешних соединений)                                       ║")

    lines.append("╚" + "═" * 78 + "╝")
    lines.append(" [q / Ctrl+C] - Выход | Обновление каждые ~1.5 сек.")
    return "\n".join(lines)

def run_monitor(once=False, rate=1.5):
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(PROXMOX_HOST, username=PROXMOX_USER, password=PROXMOX_PASS, timeout=4)

    try:
        while True:
            stdin, stdout, stderr = ssh.exec_command("python3", timeout=rate + 4)
            stdin.write(REMOTE_PROBE_SCRIPT)
            stdin.close()
            raw = stdout.read().decode('utf-8', errors='replace').strip()
            
            if raw:
                import json
                try:
                    data = json.loads(raw)
                    # Clear screen on Windows/Linux
                    if not once:
                        os.system('cls' if os.name == 'nt' else 'clear')
                    print(render_dashboard(data))
                except Exception as e:
                    print(f"Parse error: {e}\nRaw: {raw[:200]}")

            if once:
                break
            time.sleep(rate)
    except KeyboardInterrupt:
        print("\nМониторинг остановлен.")
    finally:
        ssh.close()

def main():
    parser = argparse.ArgumentParser(description="Live Traffic & Resource Monitor")
    parser.add_argument("--once", action="store_true", help="Print single snapshot and exit")
    parser.add_argument("--rate", type=float, default=1.5, help="Refresh interval in seconds (default: 1.5)")
    args = parser.parse_args()

    run_monitor(once=args.once, rate=args.rate)

if __name__ == '__main__':
    main()
