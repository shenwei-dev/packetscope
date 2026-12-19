"""统计聚合：协议层级、Top Talkers、包长分布、吞吐时间序列。"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, Iterable, List, Tuple

from .models import PacketRecord


def protocol_hierarchy(records: Iterable[PacketRecord]) -> List[Dict[str, Any]]:
    """按完整协议栈路径聚合（如 Ethernet > IPv4 > TCP > HTTP）。"""
    groups: Dict[str, Dict[str, Any]] = {}
    total_packets = 0
    total_bytes = 0
    for record in records:
        path = " > ".join(record.layers) if record.layers else "Raw"
        group = groups.get(path)
        if group is None:
            group = {"path": path, "packets": 0, "bytes": 0, "first_ts": record.timestamp, "last_ts": record.timestamp}
            groups[path] = group
        group["packets"] += 1
        group["bytes"] += record.length
        if record.timestamp < group["first_ts"]:
            group["first_ts"] = record.timestamp
        if record.timestamp > group["last_ts"]:
            group["last_ts"] = record.timestamp
        total_packets += 1
        total_bytes += record.length
    rows = sorted(groups.values(), key=lambda item: (-item["packets"], -item["bytes"], item["path"]))
    for row in rows:
        row["packet_percent"] = (row["packets"] / total_packets * 100.0) if total_packets else 0.0
        row["byte_percent"] = (row["bytes"] / total_bytes * 100.0) if total_bytes else 0.0
    return rows


def top_talkers(records: Iterable[PacketRecord], limit: int = 10) -> List[Dict[str, Any]]:
    """按 IP 地址聚合收发流量，返回字节数最高的前 limit 个端点。"""
    stats: Dict[str, Dict[str, Any]] = {}
    for record in records:
        addresses = record.fields.get("ip.addr") or record.fields.get("ipv6.addr")
        if not addresses:
            continue
        if isinstance(addresses, str):
            addresses = [addresses]
        seen = set()
        for addr in addresses:
            if addr in seen or addr == "-":
                continue
            seen.add(addr)
            entry = stats.get(addr)
            if entry is None:
                entry = {"address": addr, "packets": 0, "bytes": 0, "tx_packets": 0, "tx_bytes": 0, "rx_packets": 0, "rx_bytes": 0}
                stats[addr] = entry
            entry["packets"] += 1
            entry["bytes"] += record.length
            if addr == record.source:
                entry["tx_packets"] += 1
                entry["tx_bytes"] += record.length
            else:
                entry["rx_packets"] += 1
                entry["rx_bytes"] += record.length
    rows = sorted(stats.values(), key=lambda item: (-item["bytes"], -item["packets"], item["address"]))
    return rows[:limit]


def length_distribution(records: Iterable[PacketRecord], bucket_size: int = 128, max_buckets: int = 16) -> List[Tuple[str, int]]:
    """包长直方图，返回 [(区间标签, 包数)]。"""
    counts: Dict[int, int] = defaultdict(int)
    for record in records:
        bucket = (record.length // bucket_size) * bucket_size
        counts[bucket] += 1
    ordered = sorted(counts.items())
    if len(ordered) > max_buckets:
        head = ordered[: max_buckets - 1]
        tail_packets = sum(count for _bucket, count in ordered[max_buckets - 1:])
        last_start = ordered[max_buckets - 1][0]
        head.append((last_start, tail_packets))
        ordered = head
    return [(f"{bucket}-{bucket + bucket_size - 1}", count) for bucket, count in ordered]


def throughput_series(records: Iterable[PacketRecord], interval: float = 1.0) -> List[Dict[str, Any]]:
    """按固定时间间隔聚合吞吐量，返回按时间排序的序列。"""
    record_list = list(records)
    if not record_list:
        return []
    start = min(record.timestamp for record in record_list)
    buckets: Dict[int, Dict[str, Any]] = {}
    for record in record_list:
        index = int((record.timestamp - start) / interval)
        bucket = buckets.get(index)
        if bucket is None:
            bucket = {"bucket": index, "start_ts": start + index * interval, "packets": 0, "bytes": 0}
            buckets[index] = bucket
        bucket["packets"] += 1
        bucket["bytes"] += record.length
    return [buckets[key] for key in sorted(buckets)]
