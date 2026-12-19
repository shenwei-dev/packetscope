"""名称解析：DNS 响应 IP↔域名映射、MAC OUI 厂商、服务端口名。"""
from __future__ import annotations

import ipaddress
from typing import Dict, Iterable, Optional

from .models import PacketRecord

__all__ = [
    "SERVICE_NAMES",
    "OUI_VENDORS",
    "NameResolver",
    "service_name",
    "mac_vendor",
    "build_dns_map",
]

SERVICE_NAMES: Dict[str, str] = {
    "20": "ftp-data", "21": "ftp", "22": "ssh", "23": "telnet", "25": "smtp",
    "53": "dns", "67": "dhcp", "68": "dhcp", "69": "tftp", "80": "http",
    "110": "pop3", "123": "ntp", "135": "msrpc", "137": "netbios-ns", "138": "netbios-dgm",
    "139": "netbios-ssn", "143": "imap", "161": "snmp", "162": "snmptrap", "179": "bgp",
    "389": "ldap", "443": "https", "445": "microsoft-ds", "465": "smtps", "514": "syslog",
    "587": "submission", "636": "ldaps", "993": "imaps", "995": "pop3s", "1080": "socks",
    "1433": "ms-sql-s", "1521": "oracle", "1883": "mqtt", "2049": "nfs", "2375": "docker",
    "2376": "docker-tls", "3128": "squid", "3306": "mysql", "3389": "rdp", "5060": "sip",
    "5353": "mdns", "5432": "postgresql", "5672": "amqp", "6379": "redis", "6443": "kubernetes",
    "8080": "http-alt", "8443": "https-alt", "9090": "prometheus", "9200": "elasticsearch",
    "11211": "memcache", "27017": "mongodb",
}

# 内置常用 OUI（前三字节）厂商，可通过 load_oui_file 追加外部 manuf 文件
OUI_VENDORS: Dict[str, str] = {
    "00:50:56": "VMware",
    "00:0c:29": "VMware",
    "00:05:69": "VMware",
    "08:00:27": "PCS Systemtechnik (VirtualBox)",
    "00:15:5d": "Microsoft Hyper-V",
    "00:16:3e": "Xen virtual NIC",
    "52:54:00": "QEMU virtual NIC",
    "02:42:ac": "Docker container",
    "00:1b:21": "Intel Corporate",
    "00:1e:65": "Intel Corporate",
    "00:24:d7": "Intel Corporate",
    "3c:22:fb": "Apple",
    "f4:5c:89": "Apple",
    "a4:83:e7": "Apple",
    "00:1a:11": "Google",
    "f4:f5:e8": "Google",
    "00:e0:fc": "Huawei Technologies",
    "48:46:fb": "Huawei Technologies",
    "00:1c:42": "Parallels",
    "b8:27:eb": "Raspberry Pi Foundation",
    "dc:a6:32": "Raspberry Pi Trading",
    "e4:5f:01": "Raspberry Pi Trading",
    "00:1c:bf": "Intel Corporate",
    "00:25:90": "Super Micro Computer",
    "5c:51:88": "Samsung Electronics",
    "7c:d1:c3": "Apple",
    "18:65:90": "Apple",
    "00:26:bb": "Apple",
    "00:1d:0f": "TP-Link",
    "50:c7:bf": "TP-Link",
    "c0:25:e9": "TP-Link",
    "f4:ec:38": "TP-Link",
    "00:13:46": "D-Link",
    "00:1c:f0": "D-Link",
    "00:1b:11": "D-Link",
    "00:26:5e": "Dell",
    "b8:2a:72": "Dell",
    "00:1a:a0": "Dell",
    "3c:d9:2b": "HP",
    "00:1f:29": "HP",
    "00:25:b3": "HP",
}


def service_name(port: Optional[int]) -> str:
    if port is None:
        return ""
    return SERVICE_NAMES.get(str(port), "")


def mac_vendor(mac: str, oui_table: Optional[Dict[str, str]] = None) -> str:
    if not mac or len(mac) < 8:
        return ""
    table = oui_table or OUI_VENDORS
    return table.get(mac[:8].lower().replace("-", ":"), "")


def build_dns_map(records: Iterable[PacketRecord]) -> Dict[str, str]:
    """从 DNS 响应记录构建 IP -> 域名 映射（先到先得）。"""
    resolver = NameResolver()
    for record in records:
        resolver.add_record(record)
    return dict(resolver.ip_map)


def _load_oui_file(path: str) -> Dict[str, str]:
    vendors: Dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(None, 1)
                if len(parts) < 2:
                    continue
                prefix = parts[0].lower().replace("-", ":")[:8]
                if len(prefix) == 8 and prefix.count(":") == 2:
                    vendors[prefix] = parts[1].strip()
    except OSError:
        pass
    return vendors


class NameResolver:
    """维护当前会话的 IP→域名映射，并提供服务名与 MAC 厂商查询。"""

    def __init__(self, oui_table: Optional[Dict[str, str]] = None) -> None:
        self._ip_names: Dict[str, str] = {}
        self._oui: Dict[str, str] = dict(oui_table or OUI_VENDORS)

    @property
    def ip_map(self) -> Dict[str, str]:
        return self._ip_names

    @property
    def dns_count(self) -> int:
        return len(self._ip_names)

    def add_oui_file(self, path: str) -> int:
        extra = _load_oui_file(path)
        self._oui.update(extra)
        return len(extra)

    def add_record(self, record: PacketRecord) -> None:
        fields = record.fields
        if fields.get("dns.flags.response") != 1:
            return
        qname = fields.get("dns.qname")
        if not qname:
            return
        name = str(qname).rstrip(".")
        answers = fields.get("dns.answer") or []
        if isinstance(answers, str):
            answers = [answers]
        for answer in answers:
            for token in str(answer).replace(",", " ").split():
                try:
                    ipaddress.ip_address(token)
                except ValueError:
                    continue
                self._ip_names.setdefault(token, name)

    def add_records(self, records: Iterable[PacketRecord]) -> None:
        for record in records:
            self.add_record(record)

    def clear(self) -> None:
        self._ip_names.clear()

    def name_for_ip(self, ip: str) -> str:
        return self._ip_names.get(ip, "")

    def vendor_for_mac(self, mac: str) -> str:
        return mac_vendor(mac, self._oui)

    def service_name(self, port: Optional[int]) -> str:
        return service_name(port)

    def annotate(self, record: PacketRecord) -> Dict[str, str]:
        """返回一条记录的名称解析附加信息（供 CLI/界面展示使用）。"""
        info: Dict[str, str] = {}
        src_name = self.name_for_ip(record.source)
        dst_name = self.name_for_ip(record.destination)
        if src_name:
            info["source_name"] = src_name
        if dst_name:
            info["destination_name"] = dst_name
        sport = record.fields.get("tcp.srcport") or record.fields.get("udp.srcport")
        dport = record.fields.get("tcp.dstport") or record.fields.get("udp.dstport")
        if sport is not None:
            name = self.service_name(int(sport))
            if name:
                info["source_service"] = name
        if dport is not None:
            name = self.service_name(int(dport))
            if name:
                info["destination_service"] = name
        vendor = self.vendor_for_mac(record.source)
        if vendor:
            info["source_vendor"] = vendor
        vendor = self.vendor_for_mac(record.destination)
        if vendor:
            info["destination_vendor"] = vendor
        return info
