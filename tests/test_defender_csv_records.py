"""Logical limits on synthetic Defender CSV records."""

import unittest
from unittest.mock import Mock, patch

from lurescope import defender_csv as csv

_HEADER = 'NetworkMessageId,"Note, text",ThreatTypes,DeliveryAction,DeliveryLocation'
_ROW = "id,ok,,Delivered,Inbox"


class DefenderCSVRecords(unittest.TestCase):
    def test_header_counts_csv_syntax_and_ending_but_not_bom(self):
        header = _HEADER.replace("Note, text", "Note,\r\ntext") + "\r\n"
        raw = (header + _ROW).encode("utf-8-sig")
        with patch.object(csv, "MAX_CSV_RECORD_CHARS", len(header)):
            self.assertEqual(csv.scan(raw, Mock()), (True, False))
        with patch.object(csv, "MAX_CSV_RECORD_CHARS", len(header) - 1):
            with self.assertRaisesRegex(ValueError, "character limit"):
                csv.scan(raw, Mock())

    @patch.object(csv, "MAX_CSV_COLUMNS", 5)
    def test_multiline_record_counts_characters_across_blank_lines(self):
        for end in ("\r", "\n", "\r\n"):
            with self.subTest(end=end):
                note = "雪" * 50 + f', "first"{end}{end}last, line'
                quoted = note.replace('"', '""')
                record = f'one,"{quoted}",,Delivered,Inbox{end}'
                raw = (_HEADER + end + record + _ROW).encode()
                visit = Mock()
                with patch.object(csv, "MAX_CSV_RECORD_CHARS", len(record)):
                    csv.scan(raw, visit, max_rows=2)
                rows = (call.args for call in visit.call_args_list)
                self.assertEqual(
                    [(n, row["Note, text"], ids) for n, row, ids in rows],
                    [(2, note, ("network:one",)), (3, "ok", ("network:id",))],
                )
                visit.reset_mock()
                with patch.object(csv, "MAX_CSV_RECORD_CHARS", len(record) - 1):
                    with self.assertRaisesRegex(ValueError, "character limit"):
                        csv.scan(raw, visit)
                visit.assert_not_called()

    @patch.object(csv, "MAX_CSV_COLUMNS", 5)
    def test_column_limit_on_header_and_data_before_width_check(self):
        for header, row in (
            (_HEADER + ",Extra", _ROW),
            (_HEADER, 'id,"a\nb",,Delivered,Inbox,'),
            (_HEADER, _ROW + "," * 4096),
        ):
            with self.subTest(width=row.count(",") + 1):
                visit = Mock()
                with self.assertRaisesRegex(ValueError, "column limit"):
                    csv.scan(f"{header}\n{row}".encode(), visit)
                visit.assert_not_called()

    def test_field_limit_still_counts_utf8_bytes(self):
        raw = (_HEADER + "\n" + _ROW + "雪" * 5).encode()
        csv.scan(raw, Mock(), field_bytes=20)  # Inbox + five 3-byte characters
        with self.assertRaisesRegex(ValueError, "field byte limit"):
            csv.scan(raw + b"x", Mock(), field_bytes=20)
