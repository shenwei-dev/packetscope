"""PacketScope 命令行工具：离线读取/转换、无头抓包、触发规则自动保存。"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sys
import threading
import time
from collections import Counter
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence

from .analytics import AnalyticsStore
from .audit import AuditLog
from .capture import CaptureEngine, build_record, list_interfaces, load_file_records
from .display_filter import CompiledFilter, FilterSyntaxError, compile_filter
from .export_objects import extract_http_objects, save_http_objects
from .flows import Flow, FlowTracker, follow_stream
from .http_export import build_curl_commands, save_har
from .models import PacketRecord
from .nameres import NameResolver
from .pcap_io import PcapFileReader, PcapWriter
from .privacy import redact_body, redact_text
from .rules import TriggerWindow
from .stats import protocol_hierarchy, top_talkers
from .tls_decrypt import KeyLog, load_keylog


def _record_dict(record: PacketRecord, resolver: Optional[NameResolver] = None) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "number": record.number,
        "timestamp": record.timestamp,
        "time": datetime.fromtimestamp(record.timestamp).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "source": record.source,
        "destination": record.destination,
        "protocol": record.protocol,
        "length": record.length,
        "info": record.info,
        "layers": list(record.layers),
        "expert": [f"{item.severity}: {item.message}" for item in record.expert],
    }
    if resolver is not None:
        data.update(resolver.annotate(record))
    return data


def _display_endpoint(address: str, resolver: Optional[NameResolver]) -> str:
    if resolver is None:
        return address
    name = resolver.name_for_ip(address)
    return f"{address} ({name})" if name else address


def _render_records(records: List[PacketRecord], fmt: str, resolver: Optional[NameResolver] = None) -> str:
    if fmt == "json":
        return json.dumps([_record_dict(record, resolver) for record in records], ensure_ascii=False, indent=2)
    if fmt == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(["number", "timestamp", "source", "destination", "protocol", "length", "info"])
        for record in records:
            writer.writerow([record.number, f"{record.timestamp:.6f}", record.source, record.destination, record.protocol, record.length, record.info])
        return buffer.getvalue()
    lines = [f"{'#':>5}  {'时间':<12}  {'源地址':<22}  {'目的地址':<22}  {'协议':<7}  {'长度':>5}  摘要"]
    for record in records:
        time_text = datetime.fromtimestamp(record.timestamp).strftime("%H:%M:%S.%f")[:-3]
        source_text = _display_endpoint(record.source, resolver)
        destination_text = _display_endpoint(record.destination, resolver)
        lines.append(
            f"{record.number:>5}  {time_text:<12}  {source_text:<22}  {destination_text:<22}  {record.protocol:<7}  {record.length:>5}  {record.info}"
        )
    return "\n".join(lines) + "\n"


def _match_interface(query: str) -> Optional[tuple[str, str]]:
    interfaces = list_interfaces()
    for label, raw in interfaces:
        if query == raw:
            return label, raw
    lowered = query.lower()
    for label, raw in interfaces:
        if lowered in label.lower() or lowered in raw.lower():
            return label, raw
    return None


def _load_all(path: str, limit: int = 0) -> tuple[List[PacketRecord], FlowTracker]:
    tracker = FlowTracker()
    records: List[PacketRecord] = []
    load_file_records(path, tracker=tracker, on_batch=records.extend, limit=limit)
    return records, tracker


def _format_stats(records: List[PacketRecord], all_records: List[PacketRecord], tracker: FlowTracker) -> str:
    protocols = Counter(record.protocol for record in all_records)
    experts = sum(len(record.expert) for record in all_records)
    lines = [
        "统计摘要",
        "--------",
        f"加载数据包 : {len(all_records)}",
        f"匹配/输出  : {len(records)}",
        f"累计字节   : {sum(record.length for record in all_records)}",
        f"会话数     : {len(tracker.flows)}",
        f"专家条目   : {experts}",
        "",
        "协议分布",
    ]
    for name, count in protocols.most_common():
        lines.append(f"  {name:<12} {count:>8}")
    talkers = top_talkers(all_records, limit=8)
    if talkers:
        lines.append("")
        lines.append("Top Talkers（按字节）")
        for row in talkers:
            lines.append(f"  {row['address']:<20} {row['bytes']:>10} 字节  {row['packets']:>8} 包")
    hierarchy = protocol_hierarchy(all_records)[:8]
    if hierarchy:
        lines.append("")
        lines.append("协议层级（Top 8）")
        for row in hierarchy:
            lines.append(f"  {row['path']:<44} {row['packets']:>8} 包  {row['bytes']:>10} 字节")
    return "\n".join(lines) + "\n"


def _cmd_read(args: argparse.Namespace) -> int:
    try:
        compiled: Optional[CompiledFilter] = compile_filter(args.filter) if args.filter else None
    except FilterSyntaxError as exc:
        print(f"显示过滤器语法错误：{exc}", file=sys.stderr)
        return 1
    try:
        records, tracker = _load_all(args.path, limit=args.limit)
    except Exception as exc:
        print(f"读取失败：{exc}", file=sys.stderr)
        return 1
    audit = AuditLog(args.audit_log) if args.audit_log else None
    if audit is not None:
        audit.record("read_file", args.path, packets=len(records))
    resolver: Optional[NameResolver] = None
    if args.resolve:
        resolver = NameResolver()
        resolver.add_records(records)
    selected = records
    if compiled is not None:
        selected = [record for record in records if compiled.matches(record.fields, record.layers)]

    rendered = _render_records(selected, args.format, resolver)
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8", newline="") as fh:
                fh.write(rendered)
        except OSError as exc:
            print(f"写入输出文件失败：{exc}", file=sys.stderr)
            return 1
        print(f"已写入 {len(selected)} 条记录到 {args.output}")
    else:
        sys.stdout.write(rendered)
        if rendered and not rendered.endswith("\n"):
            sys.stdout.write("\n")

    if args.stats:
        sys.stdout.write(_format_stats(selected, records, tracker))

    if args.http_objects:
        objects = extract_http_objects(tracker.flows.values())
        if not objects:
            print("未发现可导出的 HTTP 对象")
        else:
            if args.redact:
                from dataclasses import replace

                redacted_objects = []
                for obj in objects:
                    new_body = redact_body(obj.body, obj.content_type)
                    redacted_objects.append(replace(obj, body=new_body, size=len(new_body)))
                objects = redacted_objects
            paths = save_http_objects(objects, args.http_objects)
            print(f"已导出 {len(paths)} 个 HTTP 对象到 {args.http_objects}")
            if audit is not None:
                audit.record("export_http_objects", args.http_objects, count=len(paths), redacted=bool(args.redact))

    if args.har:
        try:
            count = save_har(tracker.flows.values(), args.har, redact=args.redact)
        except Exception as exc:
            print(f"导出 HAR 失败：{exc}", file=sys.stderr)
            return 1
        print(f"已导出 {count} 个 HTTP 条目到 HAR 文件：{args.har}")
        if audit is not None:
            audit.record("export_har", args.har, entries=count, redacted=bool(args.redact))

    if args.curl is not None:
        flow = next((item for item in tracker.flows.values() if item.stream_id == args.curl), None)
        if flow is None:
            print(f"未找到流 {args.curl}", file=sys.stderr)
            return 1
        commands = build_curl_commands(flow, redact=args.redact)
        if not commands:
            print("该流中没有可转换的 HTTP 请求")
        for command in commands:
            print(command)

    if args.follow is not None:
        flow = next((item for item in tracker.flows.values() if item.stream_id == args.follow), None)
        if flow is None:
            print(f"未找到流 {args.follow}", file=sys.stderr)
            return 1
        keylog: Optional[KeyLog] = None
        if args.keylog:
            try:
                keylog = load_keylog(args.keylog)
            except OSError as exc:
                print(f"读取密钥日志失败：{exc}", file=sys.stderr)
                return 1
            if audit is not None:
                audit.record("load_keylog", args.keylog)
        result = follow_stream(flow, args.follow_mode, keylog=keylog)
        proto_label = flow.proto + (f" / {flow.app_protocol}" if flow.app_protocol else "")
        print(f"=== 流 {flow.stream_id} [{proto_label}] {flow.client_label} <-> {flow.server_label} ===")
        if result.note:
            print(f"[说明] {result.note}")
        for direction, text in result.events:
            if args.redact:
                text = redact_text(text)
            prefix = "[C] " if direction == "C" else "[S] "
            print(prefix + text)
        if audit is not None:
            audit.record("follow_stream", f"stream={flow.stream_id}")

    if args.duckdb:
        store = AnalyticsStore()
        try:
            store.ingest(records)
            store.save_to_file(args.duckdb)
        except Exception as exc:
            print(f"保存 DuckDB 文件失败：{exc}", file=sys.stderr)
            return 1
        finally:
            store.close()
        print(f"已保存 DuckDB 分析库：{args.duckdb}")
        if audit is not None:
            audit.record("save_duckdb", args.duckdb, packets=len(records))
    return 0


def _cmd_convert(args: argparse.Namespace) -> int:
    try:
        compiled = compile_filter(args.filter) if args.filter else None
    except FilterSyntaxError as exc:
        print(f"显示过滤器语法错误：{exc}", file=sys.stderr)
        return 1
    try:
        with PcapFileReader(args.input) as reader, PcapWriter(args.output) as writer:
            count = 0
            for raw in reader.packets():
                if compiled is not None:
                    from .capture import build_record

                    record = build_record(raw.data, count + 1, raw.timestamp, raw.linktype, None, raw.orig_len)
                    if not compiled.matches(record.fields, record.layers):
                        count += 1
                        continue
                writer.write(raw.timestamp, raw.data, raw.linktype, raw.orig_len)
                count += 1
    except Exception as exc:
        print(f"转换失败：{exc}", file=sys.stderr)
        return 1
    print(f"已转换并写入 {writer.count} 个数据包到 {args.output}")
    return 0


def _cmd_capture(args: argparse.Namespace) -> int:
    if args.list:
        for label, raw in list_interfaces():
            print(f"{label} | {raw}")
        return 0
    if not args.iface:
        print("请指定 --iface（可用 --list 查看网卡）", file=sys.stderr)
        return 2
    matched = _match_interface(args.iface)
    if matched is None:
        print(f"未找到匹配的网卡：{args.iface}", file=sys.stderr)
        return 1
    label, raw_device = matched

    trigger_compiled: Optional[CompiledFilter] = None
    window: Optional[TriggerWindow] = None
    if args.trigger:
        try:
            trigger_compiled = compile_filter(args.trigger)
        except FilterSyntaxError as exc:
            print(f"触发规则语法错误：{exc}", file=sys.stderr)
            return 1
        window = TriggerWindow(trigger_compiled, args.pre, args.post, args.max_triggers)

    ring_writer = None
    if args.ring_dir:
        from .ringfile import RingFileWriter

        try:
            ring_writer = RingFileWriter(
                args.ring_dir,
                max_size_bytes=int(args.ring_size_mb * 1024 * 1024),
                max_files=args.ring_count,
            )
        except Exception as exc:
            print(f"初始化环形文件失败：{exc}", file=sys.stderr)
            return 1

    engine = CaptureEngine()
    lock = threading.Lock()
    done_event = threading.Event()

    def on_record(record: PacketRecord) -> None:
        if ring_writer is not None:
            try:
                ring_writer.write(record.timestamp, record.raw, record.linktype, record.length)
            except Exception:
                pass
        if window is None:
            return
        with lock:
            finished = window.feed(record)
        if finished:
            done_event.set()

    engine.set_callback(on_record)
    ok, error = engine.start(raw_device, args.bpf, promisc=not args.no_promisc)
    if not ok:
        if ring_writer is not None:
            ring_writer.close()
        print(f"启动抓包失败：{error}", file=sys.stderr)
        return 1
    print(f"开始抓包：{label}" + (f"（BPF: {args.bpf}）" if args.bpf else ""))
    started = time.time()
    interrupted = False
    try:
        while True:
            time.sleep(0.05)
            stats = engine.get_stats()
            if args.duration and time.time() - started >= args.duration:
                break
            if args.count and stats["total"] >= args.count:
                break
            if window is not None and done_event.is_set():
                break
            if not stats["running"]:
                break
    except KeyboardInterrupt:
        interrupted = True
        print("收到中断，正在停止抓包…")
    finally:
        engine.stop()
        if ring_writer is not None:
            ring_writer.close()

    if ring_writer is not None:
        print(
            f"环形文件：写入 {ring_writer.total_packets} 个数据包，"
            f"保留 {len(ring_writer.files)} 个文件于 {args.ring_dir}"
        )
        for path in ring_writer.files:
            print(f"  {path}")

    stats = engine.get_stats()
    print(
        f"抓包结束：数据包 {stats['total']} 个，字节 {stats['bytes']}，"
        f"接收 {stats['recv']}，丢包 {stats['drop']}，网卡丢包 {stats['ifdrop']}"
        + ("（已中断）" if interrupted else "")
    )
    if stats.get("error"):
        print(f"抓包错误：{stats['error']}", file=sys.stderr)

    if window is not None:
        with lock:
            events = window.finish()
            records = window.collected_records()
        if not events:
            print("未命中触发规则")
            return 1 if stats.get("error") else 0
        for event in events:
            print(f"命中触发规则 #{event.trigger_number}：{event.trigger_info}（保留 {len(event.records)} 条记录）")
        if args.output:
            try:
                with PcapWriter(args.output) as writer:
                    for record in records:
                        writer.write(record.timestamp, record.raw, record.linktype, record.length)
            except Exception as exc:
                print(f"保存触发窗口失败：{exc}", file=sys.stderr)
                return 1
            print(f"已保存触发窗口内 {len(records)} 个数据包到 {args.output}")
    elif args.output:
        saved, save_error = engine.save_pcap(args.output)
        if not saved:
            print(f"保存失败：{save_error}", file=sys.stderr)
            return 1
        print(f"已保存 {len(engine.records)} 个数据包到 {args.output}")
    return 1 if stats.get("error") else 0


def _cmd_remote(args: argparse.Namespace) -> int:
    from .remote import iter_remote_packets

    window: Optional[TriggerWindow] = None
    if args.trigger:
        try:
            window = TriggerWindow(compile_filter(args.trigger), args.pre, args.post, args.max_triggers)
        except FilterSyntaxError as exc:
            print(f"触发规则语法错误：{exc}", file=sys.stderr)
            return 1

    tracker = FlowTracker()
    records: List[PacketRecord] = []
    stderr_chunks: List[str] = []
    error = ""
    started = time.time()
    generator = iter_remote_packets(args.command, stderr_sink=stderr_chunks)
    interrupted = False
    try:
        for raw in generator:
            record = build_record(raw.data, len(records) + 1, raw.timestamp, raw.linktype, tracker, raw.orig_len)
            records.append(record)
            if window is not None:
                if window.feed(record):
                    break
            if args.duration and time.time() - started >= args.duration:
                break
            if args.count and len(records) >= args.count:
                break
    except KeyboardInterrupt:
        interrupted = True
        print("收到中断，正在停止远程抓包…")
    except Exception as exc:
        error = str(exc)
    finally:
        try:
            generator.close()
        except Exception:
            pass

    if window is not None:
        events = window.finish()
        to_save = window.collected_records()
        if not events:
            print("未命中触发规则")
        for event in events:
            print(f"命中触发规则 #{event.trigger_number}：{event.trigger_info}（保留 {len(event.records)} 条记录）")
    else:
        to_save = records

    print(f"远程抓包结束：读取 {len(records)} 个数据包" + ("（已中断）" if interrupted else ""))
    stderr_text = "".join(stderr_chunks).strip()
    if stderr_text:
        print(f"[远端输出] {stderr_text[:2000]}", file=sys.stderr)
    if error:
        print(f"远程抓包失败：{error}", file=sys.stderr)
    if to_save and args.output:
        try:
            with PcapWriter(args.output) as writer:
                for record in to_save:
                    writer.write(record.timestamp, record.raw, record.linktype, record.length)
        except Exception as exc:
            print(f"保存远程抓包结果失败：{exc}", file=sys.stderr)
            return 1
        print(f"已保存 {len(to_save)} 个数据包到 {args.output}")
    if error:
        return 1
    if len(records) == 0 and stderr_text:
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="packetscope-cli", description="PacketScope 命令行工具（离线读取/转换、无头抓包、规则触发）")
    sub = parser.add_subparsers(dest="command", required=True)

    read = sub.add_parser("read", help="读取 pcap/pcapng 并按条件输出（table/json/csv）")
    read.add_argument("path", help="抓包文件路径（pcap / pcapng）")
    read.add_argument("--filter", "-f", default="", help="显示过滤器表达式")
    read.add_argument("--limit", "-n", type=int, default=0, help="最多读取的数据包数（0=不限）")
    read.add_argument("--format", choices=("table", "json", "csv"), default="table")
    read.add_argument("--output", "-o", default="", help="输出文件路径（默认打印到标准输出）")
    read.add_argument("--stats", action="store_true", help="打印统计摘要")
    read.add_argument("--http-objects", default="", help="导出 HTTP 对象到指定目录")
    read.add_argument("--follow", type=int, default=None, help="输出指定流号的 Follow Stream 文本")
    read.add_argument("--follow-mode", choices=("ascii", "hex"), default="ascii")
    read.add_argument("--keylog", default="", help="TLS 密钥日志（SSLKEYLOGFILE）路径")
    read.add_argument("--duckdb", default="", help="将分析库保存为 DuckDB 文件")
    read.add_argument("--resolve", action="store_true", help="启用名称解析（DNS 映射 / 服务名 / MAC 厂商）")
    read.add_argument("--redact", action="store_true", help="导出/输出前对 Cookie、Authorization、Token 等敏感信息脱敏")
    read.add_argument("--har", default="", help="导出 HTTP 流量为 HAR 1.2 文件")
    read.add_argument("--curl", type=int, default=None, help="输出指定流号的 HTTP 请求 curl 命令")
    read.add_argument("--audit-log", default="", help="将操作记录写入审计日志（JSONL）")
    read.set_defaults(func=_cmd_read)

    convert = sub.add_parser("convert", help="在 pcap / pcapng 之间转换（可按显示过滤器筛选）")
    convert.add_argument("input")
    convert.add_argument("output")
    convert.add_argument("--filter", "-f", default="", help="显示过滤器表达式")
    convert.set_defaults(func=_cmd_convert)

    capture = sub.add_parser("capture", help="无头实时抓包，支持触发规则自动保存前后窗口")
    capture.add_argument("--list", action="store_true", help="列出可用网卡")
    capture.add_argument("--iface", default="", help="网卡名称或设备标识子串")
    capture.add_argument("--bpf", default="", help="抓包前 BPF 过滤表达式")
    capture.add_argument("--duration", type=float, default=0.0, help="抓包时长（秒，0=不限）")
    capture.add_argument("--count", type=int, default=0, help="抓取达到指定包数后停止（0=不限）")
    capture.add_argument("--output", "-o", default="", help="输出 pcap/pcapng 文件路径")
    capture.add_argument("--no-promisc", action="store_true", help="关闭混杂模式")
    capture.add_argument("--trigger", default="", help="触发规则（显示过滤器表达式）")
    capture.add_argument("--pre", type=float, default=2.0, help="触发前保留秒数（默认 2）")
    capture.add_argument("--post", type=float, default=3.0, help="触发后继续保留秒数（默认 3）")
    capture.add_argument("--max-triggers", type=int, default=1, help="最多触发次数（默认 1）")
    capture.add_argument("--ring-dir", default="", help="环形文件输出目录（按大小轮转写入 pcapng）")
    capture.add_argument("--ring-size-mb", type=float, default=64.0, help="单个环形文件大小上限（MB，默认 64）")
    capture.add_argument("--ring-count", type=int, default=8, help="最多保留的环形文件数量（默认 8）")
    capture.set_defaults(func=_cmd_capture)

    from .remote import COMMAND_EXAMPLES

    remote = sub.add_parser(
        "remote",
        help="通过命令管道远程抓包（如 ssh tcpdump/dumpcap 输出 pcap/pcapng 流）",
        epilog="示例：\n  tcpdump: " + COMMAND_EXAMPLES["tcpdump"] + "\n  dumpcap: " + COMMAND_EXAMPLES["dumpcap"],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    remote.add_argument("--command", "-c", required=True, help="产生 pcap/pcapng 字节流的命令（由 shell 执行）")
    remote.add_argument("--duration", type=float, default=0.0, help="最长运行秒数（0=不限）")
    remote.add_argument("--count", type=int, default=0, help="读取达到指定包数后停止（0=不限）")
    remote.add_argument("--output", "-o", default="", help="输出 pcap/pcapng 文件路径")
    remote.add_argument("--trigger", default="", help="触发规则（显示过滤器表达式）")
    remote.add_argument("--pre", type=float, default=2.0, help="触发前保留秒数")
    remote.add_argument("--post", type=float, default=3.0, help="触发后继续保留秒数")
    remote.add_argument("--max-triggers", type=int, default=1, help="最多触发次数")
    remote.set_defaults(func=_cmd_remote)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 0
