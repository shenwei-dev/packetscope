"""pcap / pcapng 流式读写测试。"""
from __future__ import annotations

import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.pcap_io import PcapFileReader, PcapWriter, RawPacket, iter_packets, write_packets


class PcapIoTests(unittest.TestCase):
    def test_pcapng_roundtrip_nanosecond_timestamps(self) -> None:
        packets = [
            RawPacket(1700000000.123456789, b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + b"A" * 20),
            RawPacket(1700000001.5, b"\x01\x02\x03\x04\x05"),
            RawPacket(1700000002.000000001, b""),
        ]
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "test.pcapng")
            count = write_packets(path, packets)
            self.assertEqual(count, 3)
            read = list(iter_packets(path))
            self.assertEqual(len(read), 3)
            for original, loaded in zip(packets, read):
                self.assertEqual(loaded.data, original.data)
                self.assertEqual(loaded.linktype, 1)
                # 浮点秒在 1.7e9 量级的分辨率约为百纳秒级
                self.assertAlmostEqual(loaded.timestamp, original.timestamp, places=6)
            with PcapFileReader(path) as reader:
                loaded = list(reader.packets())
                self.assertEqual(reader.position, reader.size)
                self.assertEqual(len(loaded), 3)

    def test_classic_pcap_roundtrip(self) -> None:
        packets = [
            RawPacket(1700000000.25, b"\xde\xad\xbe\xef"),
            RawPacket(1700000001.75, b"\x01\x02\x03", linktype=1, orig_len=100),
        ]
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "test.pcap")
            writer = PcapWriter(path, pcapng=False)
            with writer:
                for pkt in packets:
                    writer.write(pkt.timestamp, pkt.data, pkt.linktype, pkt.orig_len)
            self.assertEqual(writer.count, 2)
            read = list(iter_packets(path))
            self.assertEqual(len(read), 2)
            self.assertEqual(read[0].data, packets[0].data)
            self.assertAlmostEqual(read[0].timestamp, packets[0].timestamp, places=6)
            self.assertEqual(read[1].data, packets[1].data)
            self.assertEqual(read[1].orig_len, 100)

    def test_pcapng_multiple_linktypes(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "multi.pcapng")
            writer = PcapWriter(path, pcapng=True)
            with writer:
                writer.write(1.0, b"\xaa\xbb", linktype=1)
                writer.write(2.0, b"\xcc\xdd\xee\xff", linktype=101)
                writer.write(3.0, b"\x11\x22", linktype=1)
            read = list(iter_packets(path))
            self.assertEqual([pkt.linktype for pkt in read], [1, 101, 1])
            self.assertEqual([pkt.data for pkt in read], [b"\xaa\xbb", b"\xcc\xdd\xee\xff", b"\x11\x22"])

    def test_big_endian_classic_pcap(self) -> None:
        header = struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        record = struct.pack(">IIII", 10, 500000, 4, 4) + b"\x01\x02\x03\x04"
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "be.pcap")
            with open(path, "wb") as fh:
                fh.write(header + record)
            read = list(iter_packets(path))
            self.assertEqual(len(read), 1)
            self.assertAlmostEqual(read[0].timestamp, 10.5, places=6)
            self.assertEqual(read[0].data, b"\x01\x02\x03\x04")

    def test_invalid_file_raises(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "bad.pcap")
            with open(path, "wb") as fh:
                fh.write(b"not a capture file at all")
            with self.assertRaises(ValueError):
                list(iter_packets(path))

    def test_pcap_timestamps_rounding_carry(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "carry.pcap")
            writer = PcapWriter(path, pcapng=False)
            with writer:
                writer.write(1700000000.9999999, b"\x00")
            read = list(iter_packets(path))
            self.assertEqual(len(read), 1)
            self.assertGreaterEqual(read[0].timestamp, 1700000001.0)
            self.assertLess(read[0].timestamp, 1700000001.01)


if __name__ == "__main__":
    unittest.main()
