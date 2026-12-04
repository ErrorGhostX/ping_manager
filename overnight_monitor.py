#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Комплексный мониторинг серверов EGX.SU:
- Внешний WEB: npm.egx.su, crafty.egx.su, TCP 443/80/8006
- Docker в LXC 103 (NPMplus + Nginx logs + active connections)
- Сервисы в LXC 511 (Crafty Controller + Java Minecraft + logs)
- OPNsense VM 104 (WAN 443 + API Interfaces)
- Proxmox VE Host (Conntrack + LoadAvg + VM/CT status)
"""

import sys
import os
import time
import socket
import ssl
import json
from datetime import datetime
import requests
import urllib3

from env_config import get_env

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    import paramiko
    PARAMIKO_AVAILABLE = True
except ImportError:
    PARAMIKO_AVAILABLE = False

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "overnight_monitor.log")
JSON_STATUS = os.path.join(BASE_DIR, "overnight_summary.json")

EXTERNAL_IP = get_env("EXTERNAL_IP", "188.190.219.169")
CHECK_INTERVAL_SEC = 10

PROXMOX_HOST = get_env("PROXMOX_HOST", "192.168.1.103")
PROXMOX_USER = get_env("PROXMOX_USER", "root")
PROXMOX_PASS = get_env("PROXMOX_PASS", "")

OPNSENSE_WAN = get_env("OPNSENSE_WAN", "192.168.36.36")
OPN_KEY = get_env("OPNSENSE_API_KEY", "")
OPN_SECRET = get_env("OPNSENSE_API_SECRET", "")
OPN_BASE = get_env("OPNSENSE_BASE", f"https://{OPNSENSE_WAN}:8443")

def log_msg(msg, to_console=True):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    formatted = f"[{timestamp}] {msg}"
    if to_console:
        print(formatted, flush=True)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(formatted + "\n")
            f.flush()
    except Exception:
        pass

def check_tcp(ip, port, timeout=1.5):
    t0 = time.time()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        s.close()
        ms = int((time.time() - t0) * 1000)
        return True, f"OPEN ({ms}ms)"
    except socket.timeout:
        return False, "TIMEOUT"
    except ConnectionRefusedError:
        return False, "REFUSED(10061)"
    except Exception as e:
        err = str(e)
        if "10035" in err:
            return False, "TIMEOUT(10035)"
        return False, err[:15]

def check_sni_https(domain, ip=EXTERNAL_IP, timeout=2.0):
    t0 = time.time()
    try:
        s = socket.create_connection((ip, 443), timeout=timeout)
        ctx = ssl._create_unverified_context()
        ss = ctx.wrap_socket(s, server_hostname=domain)
        ss.settimeout(timeout)
        req = f"GET / HTTP/1.0\r\nHost: {domain}\r\nUser-Agent: OvernightMonitor/2.0\r\n\r\n"
        ss.sendall(req.encode())
        resp = ss.recv(50).decode(errors="ignore")
        ss.close()
        ms = int((time.time() - t0) * 1000)
        status_line = resp.split("\r\n")[0]
        if "HTTP" in status_line:
            parts = status_line.split(" ")
            code = parts[1] if len(parts) >= 2 else "200"
            return True, f"HTTP {code} ({ms}ms)"
        return True, f"SSL OK ({ms}ms)"
    except socket.timeout:
        return False, "TIMEOUT"
    except ConnectionRefusedError:
        return False, "REFUSED(10061)"
    except Exception as e:
        err = str(e)
        if "10035" in err:
            return False, "TIMEOUT(10035)"
        return False, err[:15]

def get_opnsense_status():
    try:
        r = requests.get(
            f"{OPN_BASE}/api/diagnostics/interface/getInterfaceNames",
            auth=(OPN_KEY, OPN_SECRET),
            verify=False,
            timeout=2.0
        )
        if r.status_code == 200:
            return True, "API OK"
        return False, f"API HTTP {r.status_code}"
    except Exception as e:
        return False, f"API FAIL ({str(e)[:12]})"

def get_proxmox_and_containers_data():
    if not PARAMIKO_AVAILABLE:
        return None
    try:
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh.connect(PROXMOX_HOST, username=PROXMOX_USER, password=PROXMOX_PASS, timeout=3.0)

        cmd = """
echo "===CONNTRACK==="
cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo "N/A"
echo "===LOAD==="
cat /proc/loadavg 2>/dev/null || echo "N/A"
echo "===CT103_DOCKER==="
pct exec 103 -- docker ps --format "{{.Names}}: {{.Status}}" 2>/dev/null || echo "N/A"
echo "===CT103_CONNS==="
pct exec 103 -- netstat -ant 2>/dev/null | grep :443 | grep ESTABLISHED | wc -l
echo "===CT103_LOGS==="
pct exec 103 -- docker logs --tail 4 npmplus 2>&1 || echo "N/A"
echo "===CT511_PROC==="
pct exec 511 -- ps -o pid,user,%cpu,%mem,comm -C python3,java 2>/dev/null || echo "N/A"
echo "===CT511_LOGS==="
pct exec 511 -- tail -n 4 /opt/crafty-controller/crafty/crafty-4/logs/tornado-access.log 2>/dev/null || echo "N/A"
"""
        _, stdout, _ = ssh.exec_command(cmd)
        raw = stdout.read().decode("utf-8", errors="replace")
        ssh.close()

        # Парсим вывод
        sections = {}
        cur_sec = None
        for line in raw.splitlines():
            line_str = line.strip()
            if line_str.startswith("===") and line_str.endswith("==="):
                cur_sec = line_str.strip("=")
                sections[cur_sec] = []
            elif cur_sec:
                sections[cur_sec].append(line)

        res = {
            "conntrack": "\n".join(sections.get("CONNTRACK", [])).strip(),
            "loadavg": "\n".join(sections.get("LOAD", [])).strip().split(" ")[:3],
            "ct103_docker": "\n".join(sections.get("CT103_DOCKER", [])).strip(),
            "ct103_conns": "\n".join(sections.get("CT103_CONNS", [])).strip(),
            "ct103_logs": [l.strip() for l in sections.get("CT103_LOGS", []) if l.strip()],
            "ct511_proc": [l.strip() for l in sections.get("CT511_PROC", []) if l.strip()],
            "ct511_logs": [l.strip() for l in sections.get("CT511_LOGS", []) if l.strip()]
        }
        return res
    except Exception as e:
        return {"error": str(e)}

def main():
    print("=" * 80, flush=True)
    print("   КОМПЛЕКСНЫЙ НОЧНОЙ МОНИТОРИНГ СЕРВЕРОВ И КОНТЕЙНЕРОВ (EGX.SU)", flush=True)
    print(f"   Файл логов: {LOG_FILE}", flush=True)
    print(f"   Сводка JSON: {JSON_STATUS}", flush=True)
    print(f"   Интервал опроса: {CHECK_INTERVAL_SEC} сек. (Для выхода нажмите Ctrl + C)", flush=True)
    print("=" * 80, flush=True)
    log_msg("=== НОЧНОЙ МОНИТОРИНГ ЗАПУЩЕН ===")

    is_down = False
    drop_start_time = None
    total_checks = 0
    total_drops = 0
    total_down_sec = 0

    while True:
        try:
            total_checks += 1
            now = datetime.now()

            # 1. Внешние WEB проверки
            ext_80_ok, ext_80_st = check_tcp(EXTERNAL_IP, 80)
            ext_443_ok, ext_443_st = check_tcp(EXTERNAL_IP, 443)
            ext_8006_ok, ext_8006_st = check_tcp(EXTERNAL_IP, 8006)
            npm_https_ok, npm_https_st = check_sni_https("npm.egx.su")
            crafty_https_ok, crafty_https_st = check_sni_https("crafty.egx.su")

            # 2. OPNsense проверка
            opn_api_ok, opn_api_st = get_opnsense_status()
            opn_wan_ok, opn_wan_st = check_tcp(OPNSENSE_WAN, 443, timeout=1.0)

            # 3. Proxmox + Контейнеры (Docker NPM, Crafty)
            px_data = get_proxmox_and_containers_data()

            is_service_down = not (ext_443_ok and npm_https_ok)

            if is_service_down:
                if not is_down:
                    # НАЧАЛО СБОЯ
                    is_down = True
                    total_drops += 1
                    drop_start_time = now
                    log_msg("!" * 75)
                    log_msg(f"ВНИМАНИЕ! ЗАФИКСИРОВАН СБОЙ ВНЕШНЕГО ДОСТУПА НА ПОРТ 443 / HTTPS!")
                    log_msg(f"  > Внешний 443: {ext_443_st} | npm.egx.su: {npm_https_st} | crafty.egx.su: {crafty_https_st}")
                    log_msg(f"  > Внешний 80: {ext_80_st} | Proxmox 8006: {ext_8006_st}")
                    log_msg(f"  > OPNsense WAN 443: {opn_wan_st} | OPNsense API: {opn_api_st}")
                    if px_data and "error" not in px_data:
                        log_msg(f"  > Proxmox Conntrack: {px_data.get('conntrack')} | Load: {' '.join(px_data.get('loadavg', []))}")
                        log_msg(f"  > CT 103 Docker: {px_data.get('ct103_docker')} (Active 443 conns: {px_data.get('ct103_conns')})")
                        if px_data.get("ct103_logs"):
                            log_msg(f"    [Docker CT 103 Logs]:\n      " + "\n      ".join(px_data.get("ct103_logs")[-3:]))
                        if px_data.get("ct511_proc"):
                            log_msg(f"  > CT 511 Crafty Proc:\n      " + "\n      ".join(px_data.get("ct511_proc")))
                    else:
                        log_msg(f"  > Ошибка связи с Proxmox SSH: {px_data.get('error') if px_data else 'None'}")
                    log_msg("!" * 75)
                else:
                    # СБОЙ ПРОДОЛЖАЕТСЯ
                    cur_down_duration = int((now - drop_start_time).total_seconds())
                    if cur_down_duration % 60 == 0:
                        log_msg(f"[СБОЙ ПРОДОЛЖАЕТСЯ] Длительность: {cur_down_duration // 60} мин. Внешний 443: {ext_443_st}, OPN WAN: {opn_wan_st}")
            else:
                if is_down:
                    # ВОССТАНОВЛЕНИЕ
                    downtime = int((now - drop_start_time).total_seconds())
                    total_down_sec += downtime
                    is_down = False
                    mins = downtime // 60
                    secs = downtime % 60
                    log_msg("=" * 75)
                    log_msg(f"СВЯЗЬ ВОССТАНОВЛЕНА! Порт 443 и сайты снова РАБОТАЮТ!")
                    log_msg(f"  > Длительность простоя: {mins} мин {secs} сек ({downtime} сек)")
                    log_msg(f"  > Статус: npm.egx.su={npm_https_st}, crafty.egx.su={crafty_https_st}")
                    log_msg("=" * 75)

            # Периодический отчет в консоль (каждые 30 сек или при сбое)
            status_symbol = "[OK]  " if not is_service_down else "[FAIL]"
            docker_st = px_data.get("ct103_docker", "N/A")[:22] if px_data and "error" not in px_data else "SSH ERR"
            conntrack_st = px_data.get("conntrack", "N/A") if px_data and "error" not in px_data else "N/A"

            if total_checks % 3 == 0 or is_service_down:
                print(
                    f"[{now.strftime('%H:%M:%S')}] {status_symbol} "
                    f"Ext443:{ext_443_st:<14} NPM:{npm_https_st:<16} Crafty:{crafty_https_st:<16} "
                    f"Docker:{docker_st:<23} CT:{conntrack_st:<5} OPN:{opn_api_st:<7} (Дропов: {total_drops})",
                    flush=True
                )

            # Сохранение расширенного JSON статуса
            summary_data = {
                "last_update": now.strftime("%Y-%m-%d %H:%M:%S"),
                "status": "HEALTHY" if not is_service_down else "DOWN",
                "total_checks": total_checks,
                "total_drops": total_drops,
                "total_down_sec": total_down_sec,
                "services": {
                    "npm_egx_su": npm_https_st,
                    "crafty_egx_su": crafty_https_st,
                    "ext_tcp_443": ext_443_st,
                    "ext_tcp_80": ext_80_st,
                    "ext_tcp_8006": ext_8006_st,
                    "opnsense_wan_443": opn_wan_st,
                    "opnsense_api": opn_api_st
                },
                "containers": {
                    "ct103_npmplus_docker": px_data.get("ct103_docker") if px_data else None,
                    "ct103_active_443_conns": px_data.get("ct103_conns") if px_data else None,
                    "ct103_last_logs": px_data.get("ct103_logs") if px_data else None,
                    "ct511_crafty_processes": px_data.get("ct511_proc") if px_data else None,
                    "ct511_last_logs": px_data.get("ct511_logs") if px_data else None
                },
                "proxmox_host": {
                    "conntrack_count": px_data.get("conntrack") if px_data else None,
                    "loadavg": px_data.get("loadavg") if px_data else None
                }
            }
            with open(JSON_STATUS, "w", encoding="utf-8") as jf:
                json.dump(summary_data, jf, indent=2, ensure_ascii=False)

            time.sleep(CHECK_INTERVAL_SEC)

        except KeyboardInterrupt:
            log_msg("\n=== МОНИТОРИНГ ОСТАНОВЛЕН (Ctrl+C) ===")
            print("\nВыход...", flush=True)
            break
        except Exception as e:
            log_msg(f"Ошибка в цикле монитора: {e}")
            time.sleep(CHECK_INTERVAL_SEC)

if __name__ == "__main__":
    main()
