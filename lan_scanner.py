#!/usr/bin/env python3
"""
Scanner de réseau local.

Découvre les appareils connectés (scan ARP), résout leurs noms d'hôtes,
détecte les ports TCP ouverts et mesure le trafic réseau (entrant/sortant
par appareil, depuis le début du scan) via une capture de paquets en arrière-plan.

Affiche un tableau mis à jour toutes les minutes.

Prérequis :
    pip install scapy rich
    À exécuter avec les privilèges root (sudo) pour le scan ARP et la capture.

Remarque : sur un réseau commuté (switch/Wi-Fi), la capture ne voit que le
trafic diffusé (broadcast/multicast) et le trafic impliquant la machine qui
scanne. Les volumes par appareil sont donc indicatifs sauf si la carte réseau
est en mode promiscuité et que le réseau le permet.

Usage :
    sudo python3 lan_scanner.py [--interval 60] [--ports 22,80,443] [--interface eth0]
"""

import argparse
import ipaddress
import socket
import subprocess
import sys
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from scapy.all import ARP, Ether, conf, sniff, srp

try:
    from rich.console import Console
    from rich.table import Table
    HAS_RICH = True
except ImportError:
    HAS_RICH = False

console = Console() if HAS_RICH else None

DEFAULT_PORTS = [
    20, 21, 22, 23, 25, 53, 67, 68, 80, 110, 111, 135, 137, 139, 143,
    161, 389, 443, 445, 465, 514, 587, 631, 993, 995, 1433, 1521, 2222,
    2375, 3000, 3306, 3389, 5000, 5432, 5900, 6379, 8000, 8080, 8443,
    9000, 9100, 27017,
]

SCAN_START = time.time()

traffic_lock = threading.Lock()
traffic_out = defaultdict(int)
traffic_in = defaultdict(int)

devices = {}
devices_lock = threading.Lock()

stop_event = threading.Event()


def get_local_network(interface=None):
    iface = interface or conf.route.route("0.0.0.0")[0]
    for net, netmask, _gw, ifname, ip, _metric in conf.route.routes:
        if ifname != iface or not ip or ip == "0.0.0.0" or netmask == 0:
            continue
        prefixlen = bin(netmask).count("1")
        network = ipaddress.ip_network(f"{ip}/{prefixlen}", strict=False)
        if not network.is_loopback:
            return network
    raise RuntimeError(f"Pas d'adresse IPv4 valide sur l'interface {iface}")


def arp_scan(network, interface=None):
    kwargs = {"iface": interface} if interface else {}
    answered, _ = srp(
        Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network)),
        timeout=3, retry=2, verbose=False, **kwargs,
    )
    found = {}
    for _, received in answered:
        found[received.psrc] = received.hwsrc
    return found


def reverse_dns(ip):
    try:
        socket.setdefaulttimeout(1.0)
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def get_hostname(ip):
    name = reverse_dns(ip)
    if not name:
        try:
            name = socket.getnameinfo((ip, 0), 0)[0]
        except Exception:
            name = ""
    if name == ip:
        name = ""
    return name


def tcp_port_open(ip, port, timeout=0.4):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((ip, port)) == 0
    except Exception:
        return False


def scan_ports(ip, ports):
    open_ports = []
    with ThreadPoolExecutor(max_workers=50) as pool:
        results = pool.map(lambda p: (p, tcp_port_open(ip, p)), ports)
    open_ports = sorted(p for p, ok in results if ok)
    return open_ports


def port_worker(ip, ports):
    with devices_lock:
        known = ip in devices and devices[ip].get("ports_scanned")
    if not known:
        ports_open = scan_ports(ip, ports)
        with devices_lock:
            if ip in devices:
                devices[ip]["ports"] = ports_open
                devices[ip]["ports_scanned"] = True


def port_scanner_loop(ports, interval):
    while not stop_event.is_set():
        with devices_lock:
            targets = list(devices.keys())
        for ip in targets:
            if stop_event.is_set():
                break
            port_worker(ip, ports)
        stop_event.wait(interval)


def packet_handler(packet):
    try:
        ip_layer = packet["IP"]
        src, dst = ip_layer.src, ip_layer.dst
    except Exception:
        return
    length = max(len(packet), 0)
    with traffic_lock:
        traffic_out[src] += length
        traffic_in[dst] += length


def sniffer_loop(interface=None):
    kwargs = {"iface": interface} if interface else {}
    try:
        sniff(
            filter="ip",
            prn=packet_handler,
            store=False,
            stop_filter=lambda _: stop_event.is_set(),
            **kwargs,
        )
    except Exception:
        sniff(
            prn=packet_handler,
            store=False,
            stop_filter=lambda _: stop_event.is_set(),
            **kwargs,
        )


def discovery_loop(network, interface, refresh):
    while not stop_event.is_set():
        found = arp_scan(network, interface)
        with devices_lock:
            for ip, mac in found.items():
                if ip not in devices:
                    devices[ip] = {
                        "ip": ip,
                        "mac": mac,
                        "hostname": "",
                        "ports": [],
                        "ports_scanned": False,
                        "first_seen": datetime.now().strftime("%H:%M:%S"),
                    }
        ips = [d["ip"] for d in devices.values() if not d["hostname"]]
        with ThreadPoolExecutor(max_workers=32) as pool:
            for ip, name in zip(ips, pool.map(get_hostname, ips)):
                if name and ip in devices:
                    devices[ip]["hostname"] = name
        stop_event.wait(refresh)


def fmt_bytes(n):
    value = float(n)
    for unit in ("o", "Ko", "Mo", "Go"):
        if value < 1024 or unit == "Go":
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} Go"


def render_table(interval):
    with devices_lock:
        rows = sorted(devices.values(), key=lambda d: ipaddress.ip_address(d["ip"]))
    with traffic_lock:
        out = dict(traffic_out)
        inn = dict(traffic_in)
    elapsed = int(time.time() - SCAN_START)

    if HAS_RICH:
        table = Table(title=f"Appareils sur le réseau — mise à jour {datetime.now().strftime('%H:%M:%S')} (scan démarré il y a {elapsed // 60} min {elapsed % 60:02d} s)")
        table.add_column("IP", style="cyan")
        table.add_column("Nom du terminal")
        table.add_column("MAC")
        table.add_column("Ports ouverts", style="yellow")
        table.add_column("Sortie (depuis début scan)", justify="right", style="green")
        table.add_column("Entrée (depuis début scan)", justify="right", style="magenta")
        for d in rows:
            table.add_row(
                d["ip"],
                d["hostname"] or "—",
                d["mac"],
                ", ".join(map(str, d["ports"])) or "—",
                fmt_bytes(out.get(d["ip"], 0)),
                fmt_bytes(inn.get(d["ip"], 0)),
            )
        print("\033[H\033[2J", end="")
        console.print(table)
        console.print("[dim]Sortie = trafic émis par l'appareil · Entrée = trafic reçu par l'appareil[/dim]")
    else:
        print("\033[H\033[2J", end="")
        header = f"{'IP':<16} {'Nom':<28} {'MAC':<20} {'Ports ouverts':<24} {'Sortie':>12} {'Entrée':>12}"
        print(f"Appareils sur le réseau — {datetime.now().strftime('%H:%M:%S')} (scan démarré il y a {elapsed // 60} min {elapsed % 60:02d} s)")
        print(header)
        print("-" * len(header))
        for d in rows:
            ports = ", ".join(map(str, d["ports"])) or "-"
            print(f"{d['ip']:<16} {(d['hostname'] or '-'):<28} {d['mac']:<20} {ports:<24} {fmt_bytes(out.get(d['ip'], 0)):>12} {fmt_bytes(inn.get(d['ip'], 0)):>12}")


def display_loop(interval):
    while not stop_event.is_set():
        render_table(interval)
        stop_event.wait(interval)


def main():
    parser = argparse.ArgumentParser(description="Scanner de réseau local")
    parser.add_argument("--interval", type=int, default=60, help="Intervalle de mise à jour en secondes (défaut : 60)")
    parser.add_argument("--ports", type=str, default=",".join(map(str, DEFAULT_PORTS)), help="Ports TCP à tester, séparés par des virgules")
    parser.add_argument("--interface", type=str, default=None, help="Interface réseau (défaut : auto)")
    args = parser.parse_args()

    try:
        network = get_local_network()
    except Exception as exc:
        sys.exit(f"Impossible de déterminer le réseau local : {exc}")

    ports = [int(p) for p in args.ports.split(",") if p.strip()]
    print(f"Réseau : {network} — interface : {args.interface or conf.iface} — Ctrl+C pour arrêter")

    threads = [
        threading.Thread(target=sniffer_loop, args=(args.interface,), daemon=True),
        threading.Thread(target=discovery_loop, args=(network, args.interface, args.interval), daemon=True),
        threading.Thread(target=port_scanner_loop, args=(ports, args.interval), daemon=True),
        threading.Thread(target=display_loop, args=(args.interval,), daemon=True),
    ]
    for t in threads:
        t.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        stop_event.set()
        print("\nArrêt du scan.")


if __name__ == "__main__":
    main()
