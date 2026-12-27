"""Process-wide CSV field limits during overlapping and reentrant scans."""

import csv
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from lurescope import defender_csv

_TIMEOUT = 5
_BASELINE = 23
_SMALL = 32
_LARGE = 64
_ONE_ROW = (
    b"NetworkMessageId,ThreatTypes,DeliveryAction,DeliveryLocation,Subject\n"
    b"first,,Delivered,Inbox,short\n"
)
_TWO_ROWS = _ONE_ROW + b"second,,Delivered,Inbox," + b"x" * _LARGE + b"\n"


@pytest.fixture
def reader_lock(monkeypatch):
    lock = defender_csv._CSV_LOCK

    class ObservedLock:
        def __init__(self):
            self.contended = Event()
            self.release_limits = []

        def __enter__(self):
            # Signal actual contention, not just that a worker has started.
            if not lock.acquire(blocking=False):
                self.contended.set()
                # Bound even a nested scan if the lock stops being reentrant.
                assert lock.acquire(timeout=_TIMEOUT), "CSV reader lock unavailable"

        def __exit__(self, *args):
            self.release_limits.append(csv.field_size_limit())
            lock.release()

    observed = ObservedLock()
    monkeypatch.setattr(defender_csv, "_CSV_LOCK", observed)
    original = csv.field_size_limit(_BASELINE)
    try:
        yield observed
        assert csv.field_size_limit() == _BASELINE
    finally:
        csv.field_size_limit(original)


@pytest.mark.parametrize("callback_error", [False, True], ids=["success", "callback-error"])
def test_overlapping_scans_restore_limit_before_handoff(reader_lock, callback_error):
    started = Event()
    visits = []

    def first_visit(number, row, identifiers):
        visits.append(("first", number, csv.field_size_limit()))
        if number == 2:
            started.set()
            assert reader_lock.contended.wait(_TIMEOUT), "second scan did not contend"
            assert csv.field_size_limit() == _LARGE
            if callback_error:
                raise RuntimeError("visit failed")

    def second_visit(number, row, identifiers):
        visits.append(("second", number, csv.field_size_limit()))

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(defender_csv.scan, _TWO_ROWS, first_visit, field_bytes=_LARGE)
        assert started.wait(_TIMEOUT), "first scan did not visit a row"
        second = pool.submit(defender_csv.scan, _ONE_ROW, second_visit, field_bytes=_SMALL)
        if callback_error:
            with pytest.raises(RuntimeError, match="^visit failed$"):
                first.result(timeout=_TIMEOUT)
        else:
            assert first.result(timeout=_TIMEOUT) == (True, False)
        assert second.result(timeout=_TIMEOUT) == (True, False)

    expected = [("first", 2, _LARGE)]
    if not callback_error:
        expected.append(("first", 3, _LARGE))
    assert visits == [*expected, ("second", 2, _SMALL)]
    assert reader_lock.release_limits == [_BASELINE, _BASELINE]


def test_nested_scan_restores_outer_limit_before_next_row(reader_lock):
    visits = []

    def inner_visit(number, row, identifiers):
        visits.append(("inner", number, csv.field_size_limit()))

    def outer_visit(number, row, identifiers):
        visits.append(("outer", number, csv.field_size_limit()))
        if number == 2:
            assert defender_csv.scan(_ONE_ROW, inner_visit, field_bytes=_SMALL) == (True, False)
            assert csv.field_size_limit() == _LARGE

    assert defender_csv.scan(_TWO_ROWS, outer_visit, field_bytes=_LARGE) == (True, False)
    assert visits == [("outer", 2, _LARGE), ("inner", 2, _SMALL), ("outer", 3, _LARGE)]
    assert reader_lock.release_limits == [_LARGE, _BASELINE]
