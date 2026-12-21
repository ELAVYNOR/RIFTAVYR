from __future__ import annotations

import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from qito.compression.deduplication import deduplicate_with_stats
from qito.compression.evidence import EvidenceVault, REF_RE
from qito.compression.semantic import compress_checked
from qito.compression.structured import MARK, expand_tables, strict_loads
from qito.context.tokens import estimate_tokens


def payload(text):
    return text.split("\n[qito: compressed section; original:", 1)[0]


class CompressionFidelityTests(unittest.TestCase):
    def test_explicit_empty_values_and_missing_keys(self):
        rows = [{"index": i, "label": "entry", "nil": None, "blank": "",
                 "items": [], "mapping": {}, "zero": 0, "false": False}
                for i in range(90)]
        del rows[1]["nil"]
        original = json.dumps({"records": rows}, indent=4)
        for vault in (None, EvidenceVault()):
            with self.subTest(vault=vault is not None):
                result = compress_checked(original, vault=vault)
                self.assertTrue(result.changed)
                self.assertEqual(json.loads(payload(result.text)), json.loads(original))
                self.assertLess(estimate_tokens(result.text), estimate_tokens(original))
                if vault is not None:
                    ref = REF_RE.search(result.text).group()
                    self.assertEqual(vault.get(ref), original)

    def test_existing_table_round_trip(self):
        rows = [{"sequence": i, "category": "sample", "description": "entry"} for i in range(80)]
        original = json.dumps(rows, indent=2)
        result = compress_checked(original, vault=EvidenceVault())
        self.assertTrue(result.changed)
        self.assertTrue(result.text.startswith(MARK))
        self.assertEqual(json.loads(expand_tables(result.text)), rows)

    def test_jsonl_preserves_record_values(self):
        rows = [{"index": i, "label": "entry", "note": None, "tags": []} for i in range(80)]
        original = "\n".join(json.dumps(row, separators=(",    ", ":    ")) for row in rows)
        result = compress_checked(original, vault=EvidenceVault())
        self.assertTrue(result.changed)
        self.assertEqual([json.loads(line) for line in payload(result.text).splitlines()], rows)

    def test_ambiguous_documents_are_not_rewritten(self):
        for value in ('{"n":1,"n":2}', '{"n":0.123456789012345678901}',
                      '{"n":NaN}', '{"n":1e999}'):
            with self.subTest(value=value):
                original = "[\n" + ",\n".join([value] * 100) + "\n]"
                self.assertEqual(compress_checked(original, vault=EvidenceVault()).text, original)
                with self.assertRaises(ValueError):
                    strict_loads(value)

    def test_literal_table_keys_do_not_become_markers(self):
        obj = {"$t": ["left", "right"], "rows": [[1, 2]], "data": ["sample"] * 100}
        original = json.dumps(obj, indent=4)
        result = compress_checked(original, vault=EvidenceVault())
        self.assertTrue(result.changed)
        self.assertFalse(result.text.startswith(MARK))
        self.assertEqual(json.loads(payload(result.text)), obj)

    def test_malformed_table_rows_not_silently_truncated(self):
        for malformed in ('{"$t":["a","b"],"rows":[[1]]}',
                          '{"$t":["a","a"],"rows":[[1,2]]}',
                          '{"$t":"a","rows":[[1]]}'):
            self.assertEqual(expand_tables(MARK + malformed), "")

    def test_token_count_rejects_character_only_gain(self):
        original = json.dumps([{"index": i, "label": "sample"} for i in range(80)], indent=2)
        seen = []

        def count(text):
            seen.append(text)
            return 100 if text == original else 101

        vault = EvidenceVault()
        result = compress_checked(original, vault=vault, count_tokens=count)
        self.assertFalse(result.changed)
        self.assertEqual(result.text, original)
        self.assertEqual(len(vault), 0)
        self.assertGreaterEqual(len(seen), 2)
        self.assertIn("qito://evidence/", seen[-1])

    def test_escaped_surrogate_does_not_crash_token_count(self):
        original = json.dumps({"records": [chr(0xd800)] * 100}, indent=4)
        result = compress_checked(original, vault=EvidenceVault())
        self.assertEqual(json.loads(payload(result.text)), json.loads(original))

    def test_instruction_messages_are_never_deduplicated(self):
        content = "Retain this instruction. " * 20
        messages = [{"role": role, "content": content}
                    for role in ("system", "system", "developer", "developer")]
        messages.extend([{"role": "user", "content": content},
                         {"role": "user", "content": content},
                         {"role": "user", "content": content},
                         {"role": "assistant", "content": "newest"}])
        result, count = deduplicate_with_stats(messages)
        self.assertEqual(result[:4], messages[:4])
        self.assertEqual(result[-2:], messages[-2:])
        self.assertEqual(len(result), len(messages))
        self.assertEqual(count, 1)


class EvidenceRecoveryTests(unittest.TestCase):
    def test_exact_disk_roundtrip_and_corruption_detection(self):
        original = "first\r\nsecond\rthird\nनमस्ते 😀"
        with tempfile.TemporaryDirectory() as directory:
            vault = EvidenceVault(directory)
            ref = vault.put(original)
            self.assertEqual(vault.get(ref), original)
            self.assertEqual(EvidenceVault(directory).get(ref), original)
            path = next(Path(directory).glob("*.txt"))
            self.assertEqual(path.read_bytes(), original.encode("utf-8"))
            path.write_bytes(b"\xff")
            self.assertIsNone(vault.get(ref))
            self.assertIsNone(EvidenceVault(directory).get(ref))

    def test_failed_persistence_does_not_publish(self):
        with tempfile.TemporaryDirectory() as directory:
            original = "original content"
            ref = EvidenceVault().put(original)
            path = Path(directory) / (ref.rsplit("/", 1)[-1] + ".txt")
            path.write_text("wrong content")
            vault = EvidenceVault(directory)
            with self.assertRaises(OSError), self.assertLogs("qito.compression.evidence", level="ERROR"):
                vault.put(original)
            self.assertEqual(len(vault), 0)
            self.assertIsNone(vault.get(ref))

    def test_concurrent_idempotent_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            vault = EvidenceVault(directory)
            original = "line\r\n" * 1000
            with ThreadPoolExecutor(max_workers=8) as pool:
                refs = list(pool.map(vault.put, [original] * 32))
            self.assertEqual(len(set(refs)), 1)
            self.assertEqual(vault.get(refs[0]), original)
            self.assertEqual(len(list(Path(directory).iterdir())), 1)


if __name__ == "__main__":
    unittest.main()
