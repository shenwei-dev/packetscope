"""DuckDB 分析层单元测试。"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.analytics import AnalyticsStore
from app.capture import CaptureEngine


class AnalyticsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = CaptureEngine()
        self.engine.generate_demo(16)
        self.store = AnalyticsStore()
        self.store.ingest(self.engine.records)

    def tearDown(self) -> None:
        self.store.close()

    def test_schema_columns_and_counts(self) -> None:
        self.assertEqual(self.store.count, 16)
        columns, rows = self.store.query(
            "SELECT protocol, COUNT(*) AS cnt, SUM(length) AS total FROM packets GROUP BY protocol ORDER BY cnt DESC"
        )
        self.assertEqual(columns, ["protocol", "cnt", "total"])
        protocol_map = {row[0]: row[1] for row in rows}
        self.assertEqual(sum(protocol_map.values()), 16)
        self.assertIn("HTTP", protocol_map)
        self.assertIn("DNS", protocol_map)

    def test_views(self) -> None:
        columns, rows = self.store.query("SELECT * FROM protocol_stats LIMIT 3")
        self.assertIn("packets", columns)
        self.assertIn("avg_len", columns)
        self.assertTrue(rows)
        columns, rows = self.store.query("SELECT * FROM conversations LIMIT 5")
        for name in ("protocol", "endpoint_a", "endpoint_b", "packets", "bytes", "first_ts", "last_ts"):
            self.assertIn(name, columns)

    def test_ports_column(self) -> None:
        _, rows = self.store.query("SELECT no, sport, dport FROM packets ORDER BY no")
        by_no = {row[0]: (row[1], row[2]) for row in rows}
        # 演示数据第 2 条（下标 1）是 DNS 查询 53 端口
        self.assertEqual(by_no[2][1], 53)

    def test_readonly_guard(self) -> None:
        forbidden = [
            "DELETE FROM packets",
            "DROP TABLE packets",
            "INSERT INTO packets VALUES (1)",
            "UPDATE packets SET protocol='X'",
            "WITH x AS (SELECT 1) DELETE FROM packets",
            "SELECT * FROM packets; DROP TABLE packets",
            "ATTACH 'x.db' AS x",
            "PRAGMA version",
            "COPY packets TO 'out.csv'",
            "CREATE TABLE evil(a INT)",
        ]
        for sql in forbidden:
            with self.subTest(sql=sql):
                with self.assertRaises(ValueError):
                    self.store.query(sql)

        # 字符串字面量与注释中的关键字不应误伤
        columns, rows = self.store.query("SELECT 'DELETE' AS word -- DROP TABLE x")
        self.assertEqual(columns, ["word"])
        self.assertEqual(rows[0][0], "DELETE")
        columns, rows = self.store.query("WITH t AS (SELECT 1 AS v) SELECT v FROM t")
        self.assertEqual(rows[0][0], 1)

    def test_clear_resets_count(self) -> None:
        self.store.clear()
        self.assertEqual(self.store.count, 0)
        _, rows = self.store.query("SELECT COUNT(*) FROM packets")
        self.assertEqual(rows[0][0], 0)

    def test_http_and_dns_tables(self) -> None:
        _, rows = self.store.query("SELECT COUNT(*) FROM http_messages")
        self.assertGreater(rows[0][0], 0)
        _, rows = self.store.query(
            "SELECT method, host, uri FROM http_messages WHERE is_request = 1 LIMIT 1"
        )
        self.assertEqual(rows[0], ("GET", "example.com", "/index.html"))
        _, rows = self.store.query(
            "SELECT status_code FROM http_messages WHERE is_request = 0 LIMIT 1"
        )
        self.assertEqual(rows[0][0], 200)
        _, rows = self.store.query("SELECT qname, qtype, is_response FROM dns_messages ORDER BY is_response LIMIT 1")
        self.assertEqual(rows[0], ("example.com", "A", 0))
        _, rows = self.store.query("SELECT answers FROM dns_messages WHERE is_response = 1 LIMIT 1")
        self.assertIn("93.184.216.34", rows[0][0])

    def test_save_to_duckdb_file(self) -> None:
        import tempfile

        import duckdb

        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "analysis.duckdb")
            self.store.save_to_file(path)
            self.assertTrue(os.path.isfile(path))
            conn = duckdb.connect(path, read_only=True)
            try:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0], 16)
                self.assertGreater(conn.execute("SELECT COUNT(*) FROM http_messages").fetchone()[0], 0)
                self.assertGreater(conn.execute("SELECT COUNT(*) FROM dns_messages").fetchone()[0], 0)
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main()
