"""TCP connect port scanning with light banner grabbing."""
from __future__ import annotations

import asyncio

from ..net import tcp_banner
from ..ui import Console

TOP_PORTS: list[tuple[int, str]] = [
    (80, "http"),
    (443, "https"),
    (22, "ssh"),
    (21, "ftp"),
    (25, "smtp"),
    (53, "domain"),
    (8080, "http-alt"),
    (8443, "https-alt"),
    (3306, "mysql"),
    (3389, "ms-wbt"),
    (23, "telnet"),
    (110, "pop3"),
    (143, "imap"),
    (445, "microsoft-ds"),
    (139, "netbios-ssn"),
    (993, "imaps"),
    (995, "pop3s"),
    (587, "submission"),
    (465, "smtps"),
    (111, "rpcbind"),
    (135, "msrpc"),
    (1723, "pptp"),
    (5900, "vnc"),
    (8888, "http-alt"),
    (27017, "mongodb"),
    (6379, "redis"),
    (9200, "elasticsearch"),
    (5432, "postgresql"),
    (1521, "oracle"),
    (11211, "memcached"),
    (8000, "http-alt"),
    (8008, "http-alt"),
    (8081, "http-alt"),
    (8082, "http-alt"),
    (9090, "http-alt"),
    (10000, "http-alt"),
    (3000, "http-alt"),
    (5000, "http-alt"),
    (5601, "kibana"),
    (9000, "http-alt"),
    (69, "tftp"),
    (123, "ntp"),
    (161, "snmp"),
    (389, "ldap"),
    (636, "ldaps"),
    (873, "rsync"),
    (2049, "nfs"),
    (3128, "squid"),
    (5060, "sip"),
    (5061, "sips"),
    (5985, "wsman"),
    (5986, "wsman-tls"),
    (6443, "kubernetes"),
    (7001, "weblogic"),
    (8009, "ajp"),
    (8181, "http-alt"),
    (8500, "consul"),
    (9092, "kafka"),
    (9201, "http-alt"),
    (9443, "https-alt"),
    (15672, "rabbitmq"),
    (25565, "minecraft"),
    (88, "kerberos"),
    (113, "ident"),
    (179, "bgp"),
    (464, "kpasswd"),
    (500, "isakmp"),
    (514, "syslog"),
    (548, "afp"),
    (554, "rtsp"),
    (623, "ipmi"),
    (631, "ipp"),
    (646, "ldp"),
    (902, "vmware"),
    (989, "ftps-data"),
    (990, "ftps"),
    (1080, "socks"),
    (1194, "openvpn"),
    (1433, "mssql"),
    (1883, "mqtt"),
    (2000, "cisco-sccp"),
    (2222, "ethernet-ip"),
    (2375, "docker"),
    (2376, "docker-tls"),
    (2483, "oracle"),
    (3260, "iscsi"),
    (3268, "ldap-gc"),
    (3478, "stun"),
    (4443, "https-alt"),
    (5222, "xmpp"),
    (5269, "xmpp-server"),
    (5672, "amqp"),
    (5984, "couchdb"),
    (6000, "x11"),
    (6667, "irc"),
    (8006, "proxmox"),
    (8086, "influxdb"),
    (8088, "yarn"),
    (8123, "home-assistant"),
    (8140, "puppet"),
]

PORT_NAMES = dict(TOP_PORTS)


def parse_ports(spec: str | None) -> list[tuple[int, str]]:
    spec = (spec or "top20").strip().lower()
    if spec in ("top", "top20", "common"):
        return TOP_PORTS[:20]
    if spec in ("top100", "default"):
        return TOP_PORTS[:100]
    if spec in ("all", "1-1024"):
        return [(port, PORT_NAMES.get(port, "")) for port in range(1, 1025)]
    if spec in ("full", "1-65535"):
        return [(port, PORT_NAMES.get(port, "")) for port in range(1, 65536)]

    ports: list[int] = []
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            if "-" in chunk:
                start, end = chunk.split("-", 1)
                ports.extend(range(int(start), int(end) + 1))
            else:
                ports.append(int(chunk))
        except ValueError as exc:
            raise SystemExit(f"invalid port spec: {chunk!r}") from exc
    seen = list(dict.fromkeys(port for port in ports if 0 < port < 65536))
    return [(port, PORT_NAMES.get(port, "")) for port in seen]


async def run(
    ips: list[str],
    con: Console,
    *,
    ports: str | None = "top20",
    concurrency: int = 200,
    timeout: float = 2.0,
    banner: bool = True,
) -> dict:
    port_list = parse_ports(ports)
    label = ", ".join(ip for ip in ips) or "no targets"
    con.header(f"Ports \u00b7 {label}")
    if not ips:
        con.warn("no IP addresses to scan")
        return {"targets": [], "open": []}

    con.note(f"scanning {len(port_list)} port(s) on {len(ips)} host(s)")
    semaphore = asyncio.Semaphore(max(1, concurrency))
    open_ports: list[dict] = []

    async def probe(ip: str, port: int, service: str) -> None:
        async with semaphore:
            text = await tcp_banner(ip, port, timeout=timeout, grab=banner)
        if text is None:
            return
        open_ports.append({"ip": ip, "port": port, "service": service or PORT_NAMES.get(port, ""), "banner": text})

    tasks = [asyncio.create_task(probe(ip, port, service)) for ip in ips for port, service in port_list]
    if tasks:
        await asyncio.gather(*tasks)

    open_ports.sort(key=lambda item: (item["ip"], item["port"]))
    if open_ports:
        rows = [
            [f"{item['ip']}:{item['port']}", item["service"], con.safe(item["banner"] or "")]
            for item in open_ports
        ]
        con.table(rows, headers=["TARGET", "SERVICE", "BANNER"])
        con.ok(f"{len(open_ports)} open port(s)")
    else:
        con.warn("no open ports found")

    by_ip: dict[str, list[int]] = {}
    for item in open_ports:
        by_ip.setdefault(item["ip"], []).append(item["port"])
    return {"targets": ips, "open": open_ports, "by_ip": by_ip}
