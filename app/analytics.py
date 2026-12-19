"""基于 DuckDB 的数据包分析层。"""
from __future__ import annotations

import re
from typing import Any, Iterable, List, Sequence, Tuple

import duckdb

from .models import PacketRecord

_SCHEMA = """
CREATE TABLE IF NOT EXISTS packets (
    no INTEGER,
    ts DOUBLE,
    source VARCHAR,
    destination VARCHAR,
    protocol VARCHAR,
    length INTEGER,
    info VARCHAR,
    sport INTEGER,
    dport INTEGER
);
CREATE TABLE IF NOT EXISTS http_messages (
    no INTEGER,
    ts DOUBLE,
    stream INTEGER,
    is_request INTEGER,
    method VARCHAR,
    host VARCHAR,
    uri VARCHAR,
    status_code INTEGER,
    content_type VARCHAR,
    user_agent VARCHAR
);
CREATE TABLE IF NOT EXISTS dns_messages (
    no INTEGER,
    ts DOUBLE,
    id INTEGER,
    qname VARCHAR,
    qtype VARCHAR,
    is_response INTEGER,
    rcode INTEGER,
    answers VARCHAR
);
CREATE OR REPLACE VIEW protocol_stats AS
    SELECT protocol, COUNT(*) AS packets, SUM(length) AS bytes,
           ROUND(AVG(length), 1) AS avg_len
    FROM packets GROUP BY protocol ORDER BY packets DESC, protocol;
CREATE OR REPLACE VIEW conversations AS
    SELECT protocol,
           least(source, destination) AS endpoint_a,
           greatest(source, destination) AS endpoint_b,
           COUNT(*) AS packets,
           SUM(length) AS bytes,
           MIN(ts) AS first_ts,
           MAX(ts) AS last_ts
    FROM packets
    GROUP BY protocol, endpoint_a, endpoint_b
    ORDER BY packets DESC;
"""

# 只允许只读查询：先剥离注释和字符串字面量，再检查关键字
_FORBIDDEN = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|COPY|ATTACH|DETACH|PRAGMA|"
    r"CALL|EXPORT|IMPORT|SET|LOAD|INSTALL|TRUNCATE|VACUUM|CHECKPOINT|RESET|MERGE|"
    r"GRANT|REVOKE|COMMENT|ANALYZE)\b",
    re.IGNORECASE,
)
_LINE_COMMENT = re.compile(r"--[^\n]*")
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_SINGLE_QUOTED = re.compile(r"'(?:''|[^'])*'")


def _sanitize_sql(sql: str) -> str:
    text = _LINE_COMMENT.sub(" ", sql)
    text = _BLOCK_COMMENT.sub(" ", text)
    text = _SINGLE_QUOTED.sub("''", text)
    return text


class AnalyticsStore:
    """内存列式分析库：承载当前会话数据包的 SQL 分析。"""

    def __init__(self) -> None:
        self._connection = duckdb.connect(":memory:")
        self._connection.execute(_SCHEMA)
        self._count = 0

    def clear(self) -> None:
        self._connection.execute("DELETE FROM packets")
        self._connection.execute("DELETE FROM http_messages")
        self._connection.execute("DELETE FROM dns_messages")
        self._count = 0

    def ingest(self, records: Iterable[PacketRecord]) -> int:
        rows = []
        http_rows = []
        dns_rows = []
        for record in records:
            fields = record.fields
            rows.append(
                (
                    record.number,
                    record.timestamp,
                    record.source,
                    record.destination,
                    record.protocol,
                    record.length,
                    record.info,
                    _port(record, "tcp.srcport", "udp.srcport"),
                    _port(record, "tcp.dstport", "udp.dstport"),
                )
            )
            if "http.request" in fields or "http.response" in fields:
                is_request = 1 if fields.get("http.request") else 0
                status = fields.get("http.response.code")
                http_rows.append(
                    (
                        record.number,
                        record.timestamp,
                        _int_or_none(fields.get("tcp.stream")),
                        is_request,
                        fields.get("http.request.method"),
                        fields.get("http.host"),
                        fields.get("http.request.uri"),
                        int(status) if isinstance(status, int) else None,
                        fields.get("http.content_type"),
                        fields.get("http.user_agent"),
                    )
                )
            if "dns.id" in fields or "dns.qname" in fields:
                answers = fields.get("dns.answer")
                if isinstance(answers, (list, tuple)):
                    answers_text = ", ".join(str(item) for item in answers)
                else:
                    answers_text = str(answers) if answers is not None else ""
                dns_rows.append(
                    (
                        record.number,
                        record.timestamp,
                        int(fields.get("dns.id", 0)),
                        fields.get("dns.qname"),
                        fields.get("dns.qtype"),
                        int(fields.get("dns.flags.response", 0)),
                        int(fields.get("dns.rcode", 0)),
                        answers_text,
                    )
                )
        if not rows:
            return 0
        self._connection.executemany(
            "INSERT INTO packets VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows
        )
        if http_rows:
            self._connection.executemany(
                "INSERT INTO http_messages VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", http_rows
            )
        if dns_rows:
            self._connection.executemany(
                "INSERT INTO dns_messages VALUES (?, ?, ?, ?, ?, ?, ?, ?)", dns_rows
            )
        self._count += len(rows)
        return len(rows)

    def save_to_file(self, path: str) -> str:
        """把当前分析库导出为独立的 DuckDB 数据库文件。"""
        target = duckdb.connect(path)
        try:
            target.execute("DROP TABLE IF EXISTS packets")
            target.execute("DROP TABLE IF EXISTS http_messages")
            target.execute("DROP TABLE IF EXISTS dns_messages")
            target.execute(_SCHEMA)
            for table in ("packets", "http_messages", "dns_messages"):
                columns, rows = self._fetch_table(table)
                if rows:
                    placeholders = ", ".join("?" for _ in columns)
                    target.executemany(
                        f"INSERT INTO {table} VALUES ({placeholders})", [tuple(row) for row in rows]
                    )
        finally:
            target.close()
        return path

    def _fetch_table(self, table: str) -> Tuple[List[str], List[Sequence[Any]]]:
        cursor = self._connection.execute(f"SELECT * FROM {table}")
        columns = [description[0] for description in cursor.description]
        return columns, cursor.fetchall()

    @property
    def count(self) -> int:
        return self._count

    def protocol_distribution(self) -> List[Tuple[str, int]]:
        return self._connection.execute(
            "SELECT protocol, COUNT(*) AS cnt FROM packets "
            "GROUP BY protocol ORDER BY cnt DESC, protocol"
        ).fetchall()

    def top_sources(self, limit: int = 10) -> List[Tuple[str, int]]:
        return self._connection.execute(
            "SELECT source, COUNT(*) AS cnt FROM packets "
            "GROUP BY source ORDER BY cnt DESC LIMIT ?",
            [limit],
        ).fetchall()

    def top_destinations(self, limit: int = 10) -> List[Tuple[str, int]]:
        return self._connection.execute(
            "SELECT destination, COUNT(*) AS cnt FROM packets "
            "GROUP BY destination ORDER BY cnt DESC LIMIT ?",
            [limit],
        ).fetchall()

    def query(self, sql: str, limit: int = 1000) -> Tuple[List[str], List[Sequence[Any]]]:
        """执行只读 SQL，返回 (列名列表, 行数据列表)。"""
        lines = [line for line in sql.splitlines() if not line.strip().startswith("--")]
        statement = "\n".join(lines).strip().rstrip(";").strip()
        if not statement:
            raise ValueError("SQL 语句为空。")
        scrubbed = _sanitize_sql(statement)
        upper = scrubbed.strip().upper()
        if not (upper.startswith("SELECT") or upper.startswith("WITH")):
            raise ValueError("仅允许 SELECT 或 WITH 查询。")
        if ";" in scrubbed:
            raise ValueError("一次只执行一条 SQL 语句。")
        forbidden = _FORBIDDEN.search(scrubbed)
        if forbidden:
            raise ValueError(f"只读分析库不允许语句包含 {forbidden.group(1).upper()}。")

        cursor = self._connection.execute(statement)
        columns = [description[0] for description in cursor.description]
        rows = cursor.fetchmany(limit)
        return columns, rows

    def close(self) -> None:
        try:
            self._connection.close()
        except Exception:
            pass


def _int_or_none(value: Any) -> Any:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _port(record: PacketRecord, tcp_key: str, udp_key: str) -> Any:
    value = record.fields.get(tcp_key)
    if value is None:
        value = record.fields.get(udp_key)
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
