#!/usr/bin/env python3
"""
EGX.SU Pro Infrastructure Monitor & Crash Forensics GUI (monitor_gui.py)
======================================================================
Combines:
  1. Ultra-fast Raw TLS/SNI Health checks (avoids urllib redirect spikes).
  2. Real-time RX/TX network traffic rates for all containers (Crafty, NPM, OPNsense).
  3. Continuous 10-minute Rolling Buffer for Pre-Crash Forensics:
     When any failure occurs, it records a dedicated incident report with:
     - CPU load trend in the 5-10 minutes leading up to the crash
     - Peak upload (RX) and download (TX) on Crafty and NPM
     - Java/Minecraft process stats
     - Active connections at the moment of failure.
  4. Multi-Incident History List (every crash is saved and selectable, not overwritten).
  5. Copy to Clipboard & Full Log Export capabilities.

Usage:
  python monitor_gui.py
  start_gui.bat
"""

import sys
import os
import time
import socket
import ssl
import json
import threading
import collections
from datetime import datetime
import paramiko
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

from env_config import get_env

# Ensure UTF-8 output on Windows
if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

# Configuration
PROXMOX_HOST = get_env('PROXMOX_HOST', '192.168.1.103')
PROXMOX_USER = get_env('PROXMOX_USER', 'root')
PROXMOX_PASS = get_env('PROXMOX_PASS', '')
OPNSENSE_WAN = get_env('OPNSENSE_WAN', '192.168.36.36')

LOG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'logs')
INCIDENTS_DIR = os.path.join(LOG_DIR, 'incidents')
MAIN_LOG_FILE = os.path.join(LOG_DIR, 'monitor_detailed.log')

os.makedirs(INCIDENTS_DIR, exist_ok=True)

# Keep up to 120 samples (10 minutes at 5s intervals)
HISTORY_BUFFER_MAX = 120

# UI Theme Colors (Modern Dark Slate)
C_BG = "#1e1e24"
C_PANEL = "#262833"
C_PANEL_ALT = "#2c2e3d"
C_TEXT = "#e4e7eb"
C_TEXT_MUTED = "#8e9297"
C_ACCENT = "#5865f2"
C_GREEN = "#43b581"
C_RED = "#f04747"
C_YELLOW = "#faa61a"
C_BORDER = "#3a3c4d"

INTERFACES = [
    ("CT 511 (Crafty / Minecraft)", "veth511i0"),
    ("CT 103 (NPMplus Proxy)",      "veth103i0"),
    ("VM 104 (OPNsense WAN)",       "tap104i1"),
    ("VM 104 (OPNsense LAN)",       "tap104i0"),
    ("Physical NIC (Host WAN)",     "enp6s0"),
]

REMOTE_PROBE_CODE = """
import time
import subprocess
import json

def read_dev():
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
d0 = read_dev()
time.sleep(0.9)
t1 = time.time()
d1 = read_dev()
dt = max(0.001, t1 - t0)

rates = {}
for iface in d0:
    if iface in d1:
        rx = (d1[iface][0] - d0[iface][0]) / dt / 1024.0
        tx = (d1[iface][1] - d0[iface][1]) / dt / 1024.0
        rates[iface] = (round(rx, 2), round(tx, 2))

# Load & Memory
try:
    with open('/proc/loadavg') as f:
        load = [float(x) for x in f.read().strip().split()[:3]]
except Exception:
    load = [0.0, 0.0, 0.0]

try:
    with open('/proc/meminfo') as f:
        m = f.read()
    mt, ma = 0, 0
    for l in m.split('\\n'):
        if l.startswith('MemTotal:'):
            mt = int(l.split()[1]) // 1024
        elif l.startswith('MemAvailable:'):
            ma = int(l.split()[1]) // 1024
    mem = {'total': mt, 'used': mt - ma}
except Exception:
    mem = {'total': 0, 'used': 0}

# Crafty processes
crafty_procs = []
try:
    out = subprocess.check_output("pct exec 511 -- ps -eo pid,user,%cpu,%mem,comm,args --sort=-%cpu 2>/dev/null", shell=True, text=True, timeout=2)
    for l in out.strip().split('\\n')[1:6]:
        parts = l.split()
        if len(parts) >= 5 and parts[4] in ['java', 'python3', 'python', 'crafty']:
            crafty_procs.append({
                'pid': parts[0],
                'user': parts[1],
                'cpu': float(parts[2]),
                'mem': float(parts[3]),
                'comm': parts[4],
                'args': ' '.join(parts[5:])[:35]
            })
except Exception:
    pass

# Active Crafty connections (8443, 25565)
crafty_conns = []
try:
    out = subprocess.check_output("pct exec 511 -- ss -nt '( sport = :8443 or sport = :25565 )' 2>/dev/null", shell=True, text=True, timeout=2)
    for l in out.strip().split('\\n')[1:]:
        p = l.split()
        if len(p) >= 5:
            crafty_conns.append({'state': p[0], 'local': p[3], 'peer': p[4]})
except Exception:
    pass

# Active NPM connections (443, 80, 81)
npm_conns = []
try:
    out = subprocess.check_output("pct exec 103 -- netstat -nt 2>/dev/null", shell=True, text=True, timeout=2)
    for l in out.strip().split('\\n'):
        if any(f':{port}' in l for port in ['443', '80', '81']) and 'ESTABLISHED' in l:
            p = l.split()
            if len(p) >= 6:
                npm_conns.append({'local': p[3], 'peer': p[4]})
except Exception:
    pass

print(json.dumps({
    'rates': rates,
    'load': load,
    'mem': mem,
    'crafty_procs': crafty_procs,
    'crafty_conns': crafty_conns,
    'npm_conns': npm_conns
}))
"""

class MonitorEngine:
    def __init__(self, update_callback, incident_callback, log_callback):
        self.update_callback = update_callback
        self.incident_callback = incident_callback
        self.log_callback = log_callback
        self.running = False
        self.interval = 5.0
        self.ssh_client = None
        self.history_buffer = collections.deque(maxlen=HISTORY_BUFFER_MAX)
        self.incidents_list = []  # Stores all incident reports
        self.last_incident_time = 0

    def start(self):
        if not self.running:
            self.running = True
            threading.Thread(target=self._worker_loop, daemon=True).start()

    def stop(self):
        self.running = False
        if self.ssh_client:
            try:
                self.ssh_client.close()
            except Exception:
                pass
            self.ssh_client = None

    def _get_ssh(self):
        if self.ssh_client is None:
            try:
                ssh = paramiko.SSHClient()
                ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                ssh.connect(PROXMOX_HOST, username=PROXMOX_USER, password=PROXMOX_PASS, timeout=3)
                self.ssh_client = ssh
            except Exception:
                self.ssh_client = None
                return None
        return self.ssh_client

    def _check_port(self, host, port, timeout=2.5):
        t0 = time.time()
        try:
            s = socket.create_connection((host, port), timeout=timeout)
            dt = (time.time() - t0) * 1000
            s.close()
            return True, int(dt), "OK"
        except Exception as e:
            return False, 0, str(e)

    def _check_raw_tls_sni(self, domain, port=443, path="/", timeout=3.0):
        """
        Fast raw TLS handshake and HTTP HEAD check.
        Bypasses urllib redirect delays and cookie parsing.
        Directly measures network + TLS + Nginx response time.
        """
        t0 = time.time()
        try:
            s = socket.create_connection((domain, port), timeout=timeout)
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ss = ctx.wrap_socket(s, server_hostname=domain)
            req = f"HEAD {path} HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: egx_monitor/2.0\r\nConnection: close\r\n\r\n"
            ss.sendall(req.encode('utf-8'))
            resp = ss.recv(256).decode('utf-8', errors='ignore')
            ss.close()
            dt = (time.time() - t0) * 1000
            status_line = resp.split('\r\n')[0] if resp else "Empty Resp"
            code_str = status_line.split()[1] if len(status_line.split()) > 1 else status_line
            return True, int(dt), f"HTTP {code_str}"
        except Exception as e:
            return False, 0, str(e)

    def _query_proxmox_telemetry(self):
        ssh = self._get_ssh()
        if not ssh:
            return None
        try:
            stdin, stdout, stderr = ssh.exec_command("python3", timeout=6)
            stdin.write(REMOTE_PROBE_CODE)
            stdin.close()
            raw = stdout.read().decode('utf-8', errors='replace').strip()
            if raw:
                return json.loads(raw)
        except Exception:
            try:
                self.ssh_client.close()
            except Exception:
                pass
            self.ssh_client = None
        return None

    def _worker_loop(self):
        while self.running:
            t_start = time.time()
            ts_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

            # 1. Check endpoints in parallel threads with fast raw TLS
            results = {}
            threads = []

            def t_npm():
                ok, ms, detail = self._check_raw_tls_sni("npm.egx.su", 443, "/api")
                results['npm'] = {'ok': ok, 'ms': ms, 'detail': detail}

            def t_crafty():
                ok, ms, detail = self._check_raw_tls_sni("crafty.egx.su", 443, "/")
                results['crafty'] = {'ok': ok, 'ms': ms, 'detail': detail}

            def t_opn():
                ok, ms, detail = self._check_port(OPNSENSE_WAN, 443)
                results['opn_wan'] = {'ok': ok, 'ms': ms, 'detail': detail}

            def t_pve():
                ok, ms, detail = self._check_port(PROXMOX_HOST, 8006)
                results['pve_web'] = {'ok': ok, 'ms': ms, 'detail': detail}

            for fn in [t_npm, t_crafty, t_opn, t_pve]:
                th = threading.Thread(target=fn)
                th.start()
                threads.append(th)

            # 2. Get Proxmox Telemetry
            telemetry = self._query_proxmox_telemetry() or {}

            for th in threads:
                th.join(timeout=3.5)

            # 3. Assemble Snapshot
            snapshot = {
                'timestamp': time.time(),
                'time_str': ts_str,
                'endpoints': results,
                'rates': telemetry.get('rates', {}),
                'load': telemetry.get('load', [0.0, 0.0, 0.0]),
                'mem': telemetry.get('mem', {'total': 0, 'used': 0}),
                'crafty_procs': telemetry.get('crafty_procs', []),
                'crafty_conns': telemetry.get('crafty_conns', []),
                'npm_conns': telemetry.get('npm_conns', [])
            }

            self.history_buffer.append(snapshot)

            # 4. Check for Incident
            npm_ok = results.get('npm', {}).get('ok', False)
            crafty_ok = results.get('crafty', {}).get('ok', False)
            is_incident = (not npm_ok) or (not crafty_ok)

            # Format log line
            c_rx = telemetry.get('rates', {}).get('veth511i0', (0, 0))[0]
            c_tx = telemetry.get('rates', {}).get('veth511i0', (0, 0))[1]
            npm_ms = results.get('npm', {}).get('ms', 0)
            crafty_ms = results.get('crafty', {}).get('ms', 0)
            load_val = snapshot['load'][0]

            log_status = "OK" if not is_incident else "FAIL"
            log_msg = (
                f"[{ts_str}] [{log_status:4}] npm.egx.su: {npm_ms}ms | crafty.egx.su: {crafty_ms}ms "
                f"| Crafty: RX {c_rx:6.1f} KB/s TX {c_tx:6.1f} KB/s | Host Load: {load_val:.2f}"
            )

            # Console & file output
            print(log_msg)
            self._write_file_log(log_msg)
            self.log_callback(log_msg, is_incident)

            if is_incident:
                # Trigger forensic report: record EVERY incident if spaced > 15s apart
                if time.time() - self.last_incident_time > 15:
                    self.last_incident_time = time.time()
                    report = self._generate_incident_forensics(snapshot)
                    self.incidents_list.append(report)
                    self.incident_callback(report, len(self.incidents_list))

            # UI Update
            self.update_callback(snapshot)

            # Sleep remaining time
            elapsed = time.time() - t_start
            sleep_time = max(0.5, self.interval - elapsed)
            time.sleep(sleep_time)

    def _write_file_log(self, text):
        try:
            with open(MAIN_LOG_FILE, 'a', encoding='utf-8') as f:
                f.write(text + '\n')
        except Exception:
            pass

    def _generate_incident_forensics(self, current_snapshot):
        """Analyzes the past 5-10 minutes of history before the crash."""
        history = list(self.history_buffer)
        duration_sec = int(history[-1]['timestamp'] - history[0]['timestamp']) if len(history) > 1 else 0
        samples_count = len(history)

        loads = [s['load'][0] for s in history]
        avg_load = sum(loads) / len(loads) if loads else 0
        peak_load = max(loads) if loads else 0

        # Crafty bandwidth trends
        crafty_rx = [s['rates'].get('veth511i0', (0, 0))[0] for s in history]
        crafty_tx = [s['rates'].get('veth511i0', (0, 0))[1] for s in history]
        peak_crafty_rx = max(crafty_rx) if crafty_rx else 0
        avg_crafty_rx = sum(crafty_rx) / len(crafty_rx) if crafty_rx else 0
        peak_crafty_tx = max(crafty_tx) if crafty_tx else 0

        # NPM bandwidth trends
        npm_rx = [s['rates'].get('veth103i0', (0, 0))[0] for s in history]
        peak_npm_rx = max(npm_rx) if npm_rx else 0

        # Peak Java CPU in history
        peak_java_cpu = 0
        peak_java_pid = None
        for s in history:
            for p in s.get('crafty_procs', []):
                if p['comm'] == 'java' and p['cpu'] > peak_java_cpu:
                    peak_java_cpu = p['cpu']
                    peak_java_pid = p['pid']

        ts_now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        file_ts = datetime.now().strftime('%Y%m%d_%H%M%S')
        incident_id = len(self.incidents_list) + 1

        failed_summary = []
        for ep, d in current_snapshot['endpoints'].items():
            if not d.get('ok'):
                failed_summary.append(f"{ep}: {d.get('detail')}")

        report = {
            'id': incident_id,
            'timestamp': ts_now,
            'summary': f"СБОЙ #{incident_id}: " + ", ".join(failed_summary),
            'failed_endpoints': {
                k: v for k, v in current_snapshot['endpoints'].items() if not v.get('ok')
            },
            'analysis_window': f"{samples_count} замеров за последние {duration_sec // 60} мин {duration_sec % 60} сек",
            'host_metrics': {
                'peak_load_1m': round(peak_load, 2),
                'avg_load_1m': round(avg_load, 2),
                'current_load': current_snapshot['load']
            },
            'traffic_metrics': {
                'peak_crafty_upload_rx_kbs': round(peak_crafty_rx, 2),
                'avg_crafty_upload_rx_kbs': round(avg_crafty_rx, 2),
                'peak_crafty_download_tx_kbs': round(peak_crafty_tx, 2),
                'peak_npm_rx_kbs': round(peak_npm_rx, 2)
            },
            'process_metrics': {
                'peak_java_cpu_percent': peak_java_cpu,
                'peak_java_pid': peak_java_pid,
                'active_crafty_procs': current_snapshot['crafty_procs']
            },
            'active_connections_at_crash': {
                'crafty_sessions_count': len(current_snapshot['crafty_conns']),
                'npm_clients_count': len(current_snapshot['npm_conns'])
            }
        }

        # Save individual incident file
        json_path = os.path.join(INCIDENTS_DIR, f"incident_{file_ts}.json")
        try:
            with open(json_path, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
        except Exception:
            pass

        return report

# ----------------------------------------------------------------------
# Modern Dark Tkinter GUI
# ----------------------------------------------------------------------
class MonitorGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("EGX.SU Pro Monitor & Crash Forensics")
        self.geometry("1180x820")
        self.minsize(1040, 720)
        self.configure(bg=C_BG)

        self.incident_reports = {}  # Map index -> text report

        self.engine = MonitorEngine(
            update_callback=self._on_telemetry_update,
            incident_callback=self._on_incident_detected,
            log_callback=self._on_log_line
        )

        self._setup_styles()
        self._build_ui()
        self.engine.start()

    def _setup_styles(self):
        style = ttk.Style()
        style.theme_use('clam')
        style.configure('TNotebook', background=C_BG, borderwidth=0)
        style.configure('TNotebook.Tab', background=C_PANEL, foreground=C_TEXT, padding=[12, 6], font=('Segoe UI', 10, 'bold'))
        style.map('TNotebook.Tab', background=[('selected', C_ACCENT)], foreground=[('selected', '#ffffff')])

    def _build_ui(self):
        # 1. TOP HEADER & CONTROLS
        header = tk.Frame(self, bg=C_PANEL, height=55, padx=16, pady=8)
        header.pack(fill='x')

        title_lbl = tk.Label(header, text="🛡️ EGX.SU INFRASTRUCTURE & CRASH FORENSICS", font=('Segoe UI', 13, 'bold'), fg=C_TEXT, bg=C_PANEL)
        title_lbl.pack(side='left')

        # Control buttons
        self.btn_pause = tk.Button(header, text="⏸ Пауза", font=('Segoe UI', 9, 'bold'), bg=C_PANEL_ALT, fg=C_TEXT, relief='flat', padx=10, command=self._toggle_pause)
        self.btn_pause.pack(side='right', padx=4)

        btn_export = tk.Button(header, text="💾 Экспорт сводного лога", font=('Segoe UI', 9, 'bold'), bg="#2d4263", fg='#ffffff', relief='flat', padx=10, command=self._export_full_summary)
        btn_export.pack(side='right', padx=4)

        btn_logs = tk.Button(header, text="📁 Папка логов", font=('Segoe UI', 9), bg=C_PANEL_ALT, fg=C_TEXT, relief='flat', padx=8, command=lambda: os.startfile(LOG_DIR))
        btn_logs.pack(side='right', padx=4)

        # Interval combo
        lbl_int = tk.Label(header, text="Интервал:", font=('Segoe UI', 9), fg=C_TEXT_MUTED, bg=C_PANEL)
        lbl_int.pack(side='right', padx=(12, 4))
        self.cb_interval = ttk.Combobox(header, values=["3 сек", "5 сек", "10 сек", "20 сек"], width=7, state='readonly')
        self.cb_interval.set("5 сек")
        self.cb_interval.bind("<<ComboboxSelected>>", self._on_interval_change)
        self.cb_interval.pack(side='right')

        # 2. STATUS CARDS ROW
        cards_frame = tk.Frame(self, bg=C_BG, padx=12, pady=10)
        cards_frame.pack(fill='x')

        self.cards = {}
        card_defs = [
            ("npm", "🌐 npm.egx.su\n(HTTPS / API)", "Проверка..."),
            ("crafty", "🎮 crafty.egx.su\n(Панель Crafty)", "Проверка..."),
            ("opn", "🛡️ OPNsense WAN\n(192.168.36.36)", "Проверка..."),
            ("pve", "🖥️ Proxmox Host\n(192.168.1.103)", "Проверка..."),
            ("host_cpu", "⚡ Нагрузка CPU\n(Xeon E5-2666)", "--"),
            ("crafty_java", "☕ Java Minecraft\n(CT 511 CPU / RAM)", "--"),
        ]

        for i, (key, title, init_val) in enumerate(card_defs):
            f = tk.Frame(cards_frame, bg=C_PANEL, bd=1, relief='solid', padx=10, pady=8)
            f.grid(row=0, column=i, sticky='nsew', padx=4)
            cards_frame.grid_columnconfigure(i, weight=1)

            t_lbl = tk.Label(f, text=title, font=('Segoe UI', 9), fg=C_TEXT_MUTED, bg=C_PANEL, justify='center')
            t_lbl.pack()
            v_lbl = tk.Label(f, text=init_val, font=('Segoe UI', 11, 'bold'), fg=C_YELLOW, bg=C_PANEL, justify='center')
            v_lbl.pack(pady=(4, 0))
            self.cards[key] = (f, v_lbl)

        # 3. LIVE BANDWIDTH TABLE
        bw_panel = tk.LabelFrame(self, text="  🚀 Скорость сети и трафик в моменте (RX = Входящий аплоад / TX = Выгрузка)  ", font=('Segoe UI', 10, 'bold'), bg=C_PANEL, fg=C_TEXT, padx=10, pady=6)
        bw_panel.pack(fill='x', padx=16, pady=4)

        self.bw_labels = {}
        for row_idx, (name, iface) in enumerate(INTERFACES):
            lbl_name = tk.Label(bw_panel, text=name, font=('Segoe UI', 9, 'bold'), fg=C_TEXT, bg=C_PANEL, anchor='w')
            lbl_name.grid(row=row_idx, column=0, sticky='w', pady=2, padx=4)

            lbl_rx = tk.Label(bw_panel, text="RX: 0.0 KB/s", font=('Consolas', 9), fg=C_GREEN, bg=C_PANEL_ALT, width=18, padx=6)
            lbl_rx.grid(row=row_idx, column=1, sticky='e', padx=4)

            lbl_tx = tk.Label(bw_panel, text="TX: 0.0 KB/s", font=('Consolas', 9), fg=C_ACCENT, bg=C_PANEL_ALT, width=18, padx=6)
            lbl_tx.grid(row=row_idx, column=2, sticky='e', padx=4)

            self.bw_labels[iface] = (lbl_rx, lbl_tx)
        bw_panel.grid_columnconfigure(0, weight=1)

        # 4. LOWER NOTEBOOK (TABS)
        notebook = ttk.Notebook(self)
        notebook.pack(fill='both', expand=True, padx=16, pady=8)

        # Tab 1: Live Log
        t1 = tk.Frame(notebook, bg=C_PANEL)
        notebook.add(t1, text="  📜 Живой консольный лог  ")

        t1_top = tk.Frame(t1, bg=C_PANEL)
        t1_top.pack(fill='x', padx=8, pady=(4, 2))
        btn_copy_log = tk.Button(t1_top, text="📋 Копировать видимый лог", font=('Segoe UI', 8, 'bold'), bg=C_PANEL_ALT, fg=C_TEXT, relief='flat', padx=8, command=self._copy_live_log)
        btn_copy_log.pack(side='right')

        self.log_text = scrolledtext.ScrolledText(t1, bg="#14151a", fg=C_TEXT, font=('Consolas', 9), insertbackground='white', bd=0)
        self.log_text.pack(fill='both', expand=True, padx=6, pady=(0, 6))
        self.log_text.tag_config('FAIL', foreground=C_RED, font=('Consolas', 9, 'bold'))
        self.log_text.tag_config('OK', foreground=C_GREEN)

        # Tab 2: Crash Forensics (Pre-Crash 5-10 min) with MULTI-INCIDENT LIST
        t2 = tk.Frame(notebook, bg=C_PANEL)
        notebook.add(t2, text="  🚨 Расследование сбоев (Pre-Crash 5-10 мин)  ")

        t2_bar = tk.Frame(t2, bg=C_PANEL)
        t2_bar.pack(fill='x', padx=8, pady=(4, 2))

        lbl_hint = tk.Label(t2_bar, text="Выберите сбой в списке слева для детального анализа нагрузки перед падением:", font=('Segoe UI', 9), fg=C_TEXT_MUTED, bg=C_PANEL)
        lbl_hint.pack(side='left')

        btn_copy_rep = tk.Button(t2_bar, text="📋 Копировать текущий отчёт", font=('Segoe UI', 8, 'bold'), bg=C_ACCENT, fg='#ffffff', relief='flat', padx=8, command=self._copy_current_report)
        btn_copy_rep.pack(side='right', padx=4)

        btn_copy_all = tk.Button(t2_bar, text="📋 Копировать ВСЮ историю", font=('Segoe UI', 8), bg=C_PANEL_ALT, fg=C_TEXT, relief='flat', padx=8, command=self._copy_all_incidents)
        btn_copy_all.pack(side='right', padx=4)

        # Split pane: List on left, Details on right
        t2_body = tk.PanedWindow(t2, orient='horizontal', bg=C_BORDER, sashwidth=4)
        t2_body.pack(fill='both', expand=True, padx=6, pady=(2, 6))

        # Left list of incidents
        f_left = tk.Frame(t2_body, bg=C_PANEL, width=280)
        t2_body.add(f_left, minsize=220)

        lbl_list_title = tk.Label(f_left, text="ЖУРНАЛ СБОЕВ (ИСТОРИЯ)", font=('Segoe UI', 9, 'bold'), fg=C_TEXT, bg=C_PANEL, pady=4)
        lbl_list_title.pack(fill='x')

        self.incident_listbox = tk.Listbox(f_left, bg="#14151a", fg=C_TEXT, selectbackground=C_ACCENT, font=('Segoe UI', 9), bd=0)
        self.incident_listbox.pack(fill='both', expand=True, padx=2, pady=2)
        self.incident_listbox.bind('<<ListboxSelect>>', self._on_incident_selected)

        # Default item
        self.incident_listbox.insert('end', "📝 [Все сбои подряд]")

        # Right detailed text
        f_right = tk.Frame(t2_body, bg=C_PANEL)
        t2_body.add(f_right, minsize=400)

        self.forensic_text = scrolledtext.ScrolledText(f_right, bg="#14151a", fg=C_TEXT, font=('Consolas', 9), insertbackground='white', bd=0)
        self.forensic_text.pack(fill='both', expand=True, padx=2, pady=2)
        self.forensic_text.insert('end', "Здесь отобразится детальный отчёт о том, какая была нагрузка, трафик и процессы в последние 5-10 минут перед каждым сбоем.\nПока отказов не зафиксировано — система работает штатно!\n")

        # Tab 3: Active Connections
        t3 = tk.Frame(notebook, bg=C_PANEL)
        notebook.add(t3, text="  🌐 Активные подключения и клиенты  ")

        self.conn_text = scrolledtext.ScrolledText(t3, bg="#14151a", fg=C_TEXT, font=('Consolas', 9), insertbackground='white', bd=0)
        self.conn_text.pack(fill='both', expand=True, padx=6, pady=6)

        # Bottom status bar
        self.status_bar = tk.Label(self, text="Мониторинг запущен. Готов к работе.", font=('Segoe UI', 8), fg=C_TEXT_MUTED, bg=C_BG, anchor='w', padx=16)
        self.status_bar.pack(fill='x', side='bottom')

    def _toggle_pause(self):
        if self.engine.running:
            self.engine.stop()
            self.btn_pause.config(text="▶ Возобновить", bg=C_GREEN, fg='#ffffff')
            self.status_bar.config(text="Мониторинг приостановлен.")
        else:
            self.engine.start()
            self.btn_pause.config(text="⏸ Пауза", bg=C_PANEL_ALT, fg=C_TEXT)
            self.status_bar.config(text="Мониторинг возобновлен.")

    def _on_interval_change(self, event):
        val = self.cb_interval.get()
        sec = float(val.split()[0])
        self.engine.interval = sec
        self.status_bar.config(text=f"Интервал опроса изменен на {sec} сек.")

    def _on_telemetry_update(self, snapshot):
        self.after(0, self._render_telemetry, snapshot)

    def _render_telemetry(self, snapshot):
        # Update Badges
        ep = snapshot.get('endpoints', {})

        def set_badge(key, ok, text):
            f, lbl = self.cards[key]
            lbl.config(text=text, fg=C_GREEN if ok else C_RED)

        npm_info = ep.get('npm', {})
        set_badge('npm', npm_info.get('ok', False), f"{npm_info.get('detail', 'ERR')}\n({npm_info.get('ms', 0)}ms)")

        crafty_info = ep.get('crafty', {})
        set_badge('crafty', crafty_info.get('ok', False), f"{crafty_info.get('detail', 'ERR')}\n({crafty_info.get('ms', 0)}ms)")

        opn_info = ep.get('opn_wan', {})
        set_badge('opn', opn_info.get('ok', False), f"{opn_info.get('detail', 'ERR')}\n({opn_info.get('ms', 0)}ms)")

        pve_info = ep.get('pve_web', {})
        set_badge('pve', pve_info.get('ok', False), f"{pve_info.get('detail', 'ERR')}\n({pve_info.get('ms', 0)}ms)")

        # Host CPU Load
        load = snapshot.get('load', [0, 0, 0])
        f, lbl = self.cards['host_cpu']
        lbl.config(text=f"Load: {load[0]:.2f}\n5m: {load[1]:.2f}", fg=C_GREEN if load[0] < 5.0 else C_YELLOW)

        # Java Crafty
        f, lbl = self.cards['crafty_java']
        java_proc = next((p for p in snapshot.get('crafty_procs', []) if p['comm'] == 'java'), None)
        if java_proc:
            lbl.config(text=f"CPU: {java_proc['cpu']}%\nRAM: {java_proc['mem']}% (PID {java_proc['pid']})", fg=C_GREEN if java_proc['cpu'] < 80 else C_YELLOW)
        else:
            lbl.config(text="Сервер выключен\n(0.0% CPU)", fg=C_TEXT_MUTED)

        # Bandwidth table
        rates = snapshot.get('rates', {})
        for iface, (lbl_rx, lbl_tx) in self.bw_labels.items():
            rx, tx = rates.get(iface, (0.0, 0.0))
            rx_str = f"RX: {rx / 1024.0:.2f} MB/s" if rx >= 1024 else f"RX: {rx:.1f} KB/s"
            tx_str = f"TX: {tx / 1024.0:.2f} MB/s" if tx >= 1024 else f"TX: {tx:.1f} KB/s"
            lbl_rx.config(text=rx_str)
            lbl_tx.config(text=tx_str)

        # Active connections tab
        self._update_connections_tab(snapshot)

    def _update_connections_tab(self, snapshot):
        c_conns = snapshot.get('crafty_conns', [])
        n_conns = snapshot.get('npm_conns', [])
        lines = []
        lines.append(f"=== АКТИВНЫЕ ПОДКЛЮЧЕНИЯ В МОМЕНТЕ ({snapshot.get('time_str')}) ===")
        lines.append(f"\n[CT 511 Crafty / Minecraft]: {len(c_conns)} активных сессий")
        for c in c_conns:
            lines.append(f"  • {c['peer']} <---> {c['local']} ({c['state']})")

        lines.append(f"\n[CT 103 NPMplus Reverse Proxy]: {len(n_conns)} активных клиентов")
        for c in n_conns:
            lines.append(f"  • {c['peer']} <---> {c['local']}")

        self.conn_text.delete('1.0', 'end')
        self.conn_text.insert('end', '\n'.join(lines))

    def _on_log_line(self, line, is_fail):
        def _append():
            tag = 'FAIL' if is_fail else 'OK'
            self.log_text.insert('end', line + '\n', tag)
            self.log_text.see('end')
        self.after(0, _append)

    def _format_incident_report(self, report):
        lines = []
        lines.append("=" * 80)
        lines.append(f"🚨 {report['summary']} (Время: {report['timestamp']})")
        lines.append("=" * 80)
        lines.append("\n❌ ОТКАЗАВШИЕ СЕРВИСЫ:")
        for ep, d in report['failed_endpoints'].items():
            lines.append(f"  • {ep}: {d.get('detail')} (Задержка: {d.get('ms')}ms)")

        lines.append(f"\n📊 АНАЛИЗ НАГРУЗКИ ЗА {report['analysis_window']} ПЕРЕД СБОЕМ:")
        hm = report['host_metrics']
        lines.append(f"  • Пиковый Load Average на хосте: {hm['peak_load_1m']} (Средний: {hm['avg_load_1m']})")
        lines.append(f"  • Текущая нагрузка в момент сбоя: 1m={hm['current_load'][0]}, 5m={hm['current_load'][1]}, 15m={hm['current_load'][2]}")

        tm = report['traffic_metrics']
        lines.append(f"  • Скорость заливки в Crafty (RX): Пик = {tm['peak_crafty_upload_rx_kbs']} KB/s | Средняя = {tm['avg_crafty_upload_rx_kbs']} KB/s")
        lines.append(f"  • Пиковая отдача из Crafty (TX): {tm['peak_crafty_download_tx_kbs']} KB/s")
        lines.append(f"  • Пиковый трафик NPMplus (RX): {tm['peak_npm_rx_kbs']} KB/s")

        pm = report['process_metrics']
        lines.append(f"  • Пиковая нагрузка Java Minecraft: {pm['peak_java_cpu_percent']}% CPU (PID {pm['peak_java_pid']})")
        if pm.get('active_crafty_procs'):
            lines.append("  • Процессы в CT 511 в момент сбоя:")
            for p in pm['active_crafty_procs']:
                lines.append(f"      - {p['comm']} (PID {p['pid']}): {p['cpu']}% CPU, {p['mem']}% RAM")

        ac = report.get('active_connections_at_crash', {})
        lines.append(f"\n🌐 ПОДКЛЮЧЕНИЯ В МОМЕНТ СБОЯ:")
        lines.append(f"  • Сессий в Crafty: {ac.get('crafty_sessions_count', 0)}")
        lines.append(f"  • Клиентов в NPMplus: {ac.get('npm_clients_count', 0)}")
        lines.append("\n" + "-" * 80 + "\n")
        return '\n'.join(lines)

    def _on_incident_detected(self, report, incident_num):
        def _render():
            report_text = self._format_incident_report(report)
            self.incident_reports[incident_num] = report_text

            # Add to listbox
            list_label = f"🚨 Сбой #{incident_num} [{report['timestamp'].split()[1]}]"
            self.incident_listbox.insert('end', list_label)
            # Select new incident
            idx = self.incident_listbox.size() - 1
            self.incident_listbox.selection_clear(0, 'end')
            self.incident_listbox.selection_set(idx)
            self.incident_listbox.see(idx)

            self.forensic_text.delete('1.0', 'end')
            self.forensic_text.insert('1.0', report_text)

            self.status_bar.config(text=f"⚠️ ВНИМАНИЕ! Зафиксирован {list_label} в {report['timestamp']}!", fg=C_RED)
        self.after(0, _render)

    def _on_incident_selected(self, event):
        sel = self.incident_listbox.curselection()
        if not sel:
            return
        idx = sel[0]
        self.forensic_text.delete('1.0', 'end')

        if idx == 0:
            # Show ALL incidents concatenated
            if not self.incident_reports:
                self.forensic_text.insert('end', "Сбоев пока не зафиксировано!\n")
            else:
                combined = []
                for inc_id in sorted(self.incident_reports.keys()):
                    combined.append(self.incident_reports[inc_id])
                self.forensic_text.insert('end', "\n".join(combined))
        else:
            inc_id = idx  # 1-indexed matches listbox index 1, 2, ...
            report_text = self.incident_reports.get(inc_id, "Отчёт не найден.")
            self.forensic_text.insert('end', report_text)

    def _copy_current_report(self):
        txt = self.forensic_text.get('1.0', 'end-1c')
        if txt.strip():
            self.clipboard_clear()
            self.clipboard_append(txt)
            messagebox.showinfo("Скопировано", "Отчёт расследования скопирован в буфер обмена!")

    def _copy_all_incidents(self):
        if not self.incident_reports:
            messagebox.showinfo("Инфо", "История сбоев пуста.")
            return
        combined = []
        for inc_id in sorted(self.incident_reports.keys()):
            combined.append(self.incident_reports[inc_id])
        full_txt = "\n".join(combined)
        self.clipboard_clear()
        self.clipboard_append(full_txt)
        messagebox.showinfo("Скопировано", f"Вся история ({len(self.incident_reports)} сбоев) скопирована в буфер обмена!")

    def _copy_live_log(self):
        txt = self.log_text.get('1.0', 'end-1c')
        if txt.strip():
            self.clipboard_clear()
            self.clipboard_append(txt)
            messagebox.showinfo("Скопировано", "Видимый лог скопирован в буфер обмена!")

    def _export_full_summary(self):
        ts = datetime.now().strftime('%Y%m%d_%H%M%S')
        out_path = os.path.join(LOG_DIR, f"summary_report_{ts}.txt")

        lines = []
        lines.append("=" * 80)
        lines.append(f"  EGX.SU СВОДНЫЙ ОТЧЁТ О СОСТОЯНИИ КЛАСТЕРА И ИСТОРИИ СБОЕВ")
        lines.append(f"  Дата генерации: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("=" * 80)
        lines.append(f"\nВсего зафиксировано инцидентов: {len(self.incident_reports)}")
        lines.append("-" * 80)

        for inc_id in sorted(self.incident_reports.keys()):
            lines.append(self.incident_reports[inc_id])

        lines.append("\n" + "=" * 80)
        lines.append("ПОСЛЕДНИЕ ЗАПИСИ ЛОГА ТЕЛЕМЕТРИИ:")
        lines.append("=" * 80)
        try:
            with open(MAIN_LOG_FILE, 'r', encoding='utf-8', errors='ignore') as f:
                recent_logs = f.readlines()[-100:]
                lines.extend([l.rstrip() for l in recent_logs])
        except Exception:
            pass

        try:
            with open(out_path, 'w', encoding='utf-8') as f:
                f.write("\n".join(lines))
            self.clipboard_clear()
            self.clipboard_append(out_path)
            messagebox.showinfo("Экспорт завершен", f"Сводный лог успешно сгенерирован:\n{out_path}\n\n(Путь к файлу скопирован в буфер обмена!)")
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось сохранить файл: {e}")

def main():
    app = MonitorGUI()
    app.mainloop()

if __name__ == '__main__':
    main()
