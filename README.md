# ping_manager

Набор инструментов мониторинга доступности, пинга/задержек, сетевого трафика и расследования инцидентов для инфраструктуры (Proxmox VE, OPNsense, NPMplus, Crafty).

---

## Быстрый старт

1. Установите зависимости:
   ```bash
   pip install -r requirements.txt
   ```
2. Создайте локальный файл `.env` на основе `.env.example` и укажите реальные параметры подключения:
   ```bash
   cp .env.example .env
   ```
   (Настройки загружаются автоматически через [env_config.py](env_config.py).)

---

## Компоненты мониторинга

### 1. Графическая панель + расследование сбоев (`monitor_gui.py`)
Запуск: двойной клик по `start_gui.bat` или:
```bash
python monitor_gui.py
```
Возможности:
* Проверка доступности `proxy.example.com`, `panel.example.com`, `OPNsense WAN`, `Proxmox 8006` через быстрые raw TLS/SNI и TCP-пробы с замером задержки (мс).
* Мониторинг трафика RX/TX в реальном времени по интерфейсам (`CT 511`, `CT 103`, `VM 104 WAN/LAN`, `enp6s0`) и загрузки процессов Java/Crafty.
* **Pre-Crash Forensics**: кольцевой буфер телеметрии за последние 10 минут; при любом сбое формирует отчёт в `logs/incidents/incident_<дата_время>.json`.

### 2. Консольный монитор трафика (`live_traffic_monitor.py`)
Запуск: `live_traffic.bat` или:
```bash
python live_traffic_monitor.py
python live_traffic_monitor.py --once
python live_traffic_monitor.py --rate 1.5
```
Выводит в терминале живую таблицу скорости RX/TX, загрузку CPU/RAM, процессы Crafty и активные сетевые подключения.

### 3. Фоновый ночной монитор (`overnight_monitor.py`)
Запуск: `start_monitor.bat` или:
```bash
python overnight_monitor.py
```
Опрашивает внешние и внутренние порты, HTTPS/SNI и API OPNsense каждые 10 секунд, фиксируя сбои, время простоя и диагностику Proxmox/Docker в `overnight_monitor.log` и `overnight_summary.json`.

---

## Структура каталога

* `monitor_gui.py` / `start_gui.bat` — GUI-монитор и система анализа инцидентов.
* `live_traffic_monitor.py` / `live_traffic.bat` — консольный дашборд трафика и активных сессий.
* `overnight_monitor.py` / `start_monitor.bat` — фоновый монитор доступности.
* `env_config.py` — загрузчик переменных окружения из `.env` (`python-dotenv` + fallback на stdlib).
* `.env.example` — шаблон переменных окружения (реальный `.env` исключён в `.gitignore`).
* `logs/` *(gitignored)* — детальные логи и отчёты об инцидентах (`logs/incidents/`).
