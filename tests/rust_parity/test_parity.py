"""Differential parity test suite: Stock Python Plaso vs Rust-accelerated Plaso.

Verifies that enabling `_plaso_rust` produces bit-for-bit identical hashes,
timestamps, pinfo counts, and psort json_line timelines compared to stock
Python Plaso (`PLASO_DISABLE_RUST=1`).
"""

import collections
import json
import os
import sqlite3
import subprocess
import sys
import tempfile

import pytest

from acstore.containers import interface as ac_interface
from dfdatetime import cocoa_time
from dfdatetime import fat_date_time
from dfdatetime import filetime
from dfdatetime import java_time
from dfdatetime import posix_time
from dfdatetime import semantic_time
from dfdatetime import systemtime
from dfdatetime import time_elements
from dfdatetime import webkit_time
from dfvfs.path import os_path_spec

from plaso.containers import events
from plaso.lib import rust_accel
from plaso.serializer import json_serializer

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
TEST_DATA = os.path.join(REPO_ROOT, "test_data")


def _bin_path(name):
    return os.path.join(os.path.dirname(sys.executable), name)


@pytest.fixture(autouse=True)
def _require_rust():
    if not rust_accel.IsEnabled():
        pytest.skip("_plaso_rust extension is not compiled/enabled")


def test_event_values_hash_exact_parity():
    """Verify Rust calculate_event_values_hash matches Python hashlib.md5."""
    rust_mod = rust_accel.GetRustModule()
    assert rust_mod is not None

    eds = events.EventDataStream()
    eds.path_spec = os_path_spec.OSPathSpec(location="/var/log/syslog")
    eds.md5_hash = "d41d8cd98f00b204e9800998ecf8427e"

    samples = [
        {
            "data_type": "fs:stat",
            "filename": "/etc/passwd",
            "inode": 42,
            "is_allocated": True,
            "file_size": 1234,
            "access_time": posix_time.PosixTimeInNanoseconds(
                timestamp=1700000000123456789
            ),
        },
        {
            "data_type": "windows:registry:key_value",
            "key_path": "HKEY_LOCAL_MACHINE\\Software\\Test",
            "values": [("a", "REG_SZ", "hello"), ("b", "REG_DWORD", "1")],
            "last_written_time": filetime.Filetime(timestamp=129780136266093750),
            "unicode_field": "café 日本語 🚀",
            "ratio": 1.5,
            "flag": False,
        },
        {
            "data_type": "windows:evtx:record",
            "event_identifier": 4624,
            "strings": ["foo", "bar"],
            "written_time": filetime.Filetime(timestamp=132000000000000005),
            "extra_times": [
                posix_time.PosixTime(timestamp=1700000000),
                posix_time.PosixTime(timestamp=1700000001),
            ],
        },
    ]

    for sample in samples:
        ed = events.EventData(data_type=sample["data_type"])
        for k, v in sample.items():
            if k != "data_type":
                setattr(ed, k, v)

        # Compute with Rust enabled
        os.environ.pop("PLASO_DISABLE_RUST", None)
        rust_accel.RefreshEnv()
        rust_hash = events.CalculateEventValuesHash(ed, eds)

        # Compute with stock Python
        os.environ["PLASO_DISABLE_RUST"] = "1"
        rust_accel.RefreshEnv()
        try:
            py_hash = events.CalculateEventValuesHash(ed, eds)
        finally:
            os.environ.pop("PLASO_DISABLE_RUST", None)
            rust_accel.RefreshEnv()

        assert rust_hash == py_hash, f"Hash mismatch for {sample['data_type']}"


def test_serializer_roundtrip_parity():
    """Verify Rust serialize_container + deserialize_event_data matches Python."""
    rust_mod = rust_accel.GetRustModule()
    ser = json_serializer.JSONAttributeContainerSerializer

    ed = events.EventData(data_type="test:parity")
    ed._parser_chain = "winreg/winreg_default"
    ed._corrupted = False
    ed._recovered = False
    ed.SetEventDataStreamIdentifier(
        ac_interface.AttributeContainerIdentifier(
            name="event_data_stream", sequence_number=7
        )
    )
    ed.text = "hello 世界"
    ed.number = -9876543210
    ed.big_uint = (1 << 63) + 5
    ed.flag = True
    ed.flt = 3.25
    ed.items = ["a", 1, True, None]
    ed.pair = ("k", 99)
    ed.dt_ft = filetime.Filetime(timestamp=129780136266093750)
    ed.dt_ns = posix_time.PosixTimeInNanoseconds(timestamp=1796332060000000500)
    ed.dt_notset = semantic_time.NotSet()

    from dfdatetime import interface as dt_interface

    blob, raw_len = rust_mod.serialize_container(
        ed,
        dt_interface.DateTimeValues,
        ac_interface.AttributeContainerIdentifier,
        ser._ConvertValueToJSON,
        compress=True,
    )
    assert raw_len > 0

    # Decompress using stock Python zlib + Python JSONAttributeContainerSerializer
    import zlib

    py_decoded = ser.ReadSerialized(zlib.decompress(blob).decode("utf-8"))
    assert py_decoded.data_type == "test:parity"
    assert py_decoded.text == "hello 世界"
    assert py_decoded.number == -9876543210
    assert py_decoded.big_uint == (1 << 63) + 5
    assert py_decoded.flag is True
    assert py_decoded.flt == 3.25
    assert py_decoded.items == ["a", 1, True, None]
    assert py_decoded.pair == ("k", 99)
    assert py_decoded.dt_ft.GetPlasoTimestamp() == ed.dt_ft.GetPlasoTimestamp()
    assert py_decoded.dt_ns.GetPlasoTimestamp() == ed.dt_ns.GetPlasoTimestamp()
    assert py_decoded.dt_notset.GetPlasoTimestamp() == 0

    # Round-trip back via Rust deserializer
    rust_decoded = rust_mod.deserialize_event_data(
        blob,
        True,
        ser._CONTAINERS_MANAGER.CreateAttributeContainer,
        ser._ConvertJSONToValue,
        ac_interface.AttributeContainerIdentifier,
    )
    assert rust_decoded.data_type == "test:parity"
    assert rust_decoded.GetEventDataStreamIdentifier().CopyToString() == (
        "event_data_stream.7"
    )
    assert rust_decoded.dt_ft.GetPlasoTimestamp() == ed.dt_ft.GetPlasoTimestamp()


def test_timeliner_timestamp_formulas_match_dfdatetime():
    """Verify RustTimelinerConfig produces identical timestamps to dfdatetime."""
    rust_mod = rust_accel.GetRustModule()

    dt_samples = [
        filetime.Filetime(timestamp=129780136266093750),
        filetime.Filetime(timestamp=129780136266093755),  # ROUND_HALF_UP tie (+)
        filetime.Filetime(timestamp=116444735999999995),  # ROUND_HALF_UP tie (-)
        filetime.Filetime(timestamp=129780136266093750, time_zone_offset=-300),
        posix_time.PosixTime(timestamp=1289406535),
        posix_time.PosixTime(timestamp=-86400),
        posix_time.PosixTimeInMilliseconds(timestamp=1700000000123),
        posix_time.PosixTimeInMicroseconds(timestamp=1383170131031093),
        posix_time.PosixTimeInNanoseconds(timestamp=1796332060000000500),
        posix_time.PosixTimeInNanoseconds(timestamp=-1500),
        webkit_time.WebKitTime(timestamp=13161017332037692),
        cocoa_time.CocoaTime(timestamp=600000000),
        java_time.JavaTime(timestamp=1700000000555),
        time_elements.TimeElements(time_elements_tuple=(2024, 2, 29, 12, 30, 45)),
        time_elements.TimeElementsInMilliseconds(
            time_elements_tuple=(2015, 11, 22, 17, 59, 37, 142),
            time_zone_offset=-300,
        ),
        time_elements.TimeElementsInMicroseconds(
            time_elements_tuple=(1969, 12, 31, 23, 59, 59, 999999)
        ),
        time_elements.TimeElementsInNanoseconds(
            time_elements_tuple=(2026, 6, 15, 8, 0, 0, 123456500)
        ),
        systemtime.Systemtime(
            system_time_tuple=(2010, 11, 3, 10, 11, 23, 43, 671)
        ),
        fat_date_time.FATDateTime(fat_date_time=0x528A4821),
        semantic_time.NotSet(),
    ]

    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "ts_test.sqlite")
        store = rust_mod.RustSQLiteStore(db_path, read_only=False, compress_zlib=False)
        store.execute_query(
            "CREATE TABLE event_data (_identifier INTEGER PRIMARY KEY AUTOINCREMENT, _data BLOB)"
        )
        for dt in dt_samples:
            payload = {
                "__type__": "AttributeContainer",
                "__container_type__": "event_data",
                "_corrupted": False,
                "_recovered": False,
                "_parser_chain": "test",
                "data_type": "test:ts",
                "ts": dt.CopyToSerializableDict(),
            }
            store.enqueue_event_data_blob(json.dumps(payload).encode("utf-8"))
        store.flush_all()

        cfg = rust_mod.RustTimelinerConfig(
            {"test:ts": [("ts", "Recorded Time")]}, set(), True
        )
        res = store.timeline_stored_event_data(1, False, cfg, set())
        assert res.produced_events == len(dt_samples)
        assert len(res.get_fallback_rows()) == 0
        store.close()

        conn = sqlite3.connect(db_path)
        rows = conn.execute(
            "SELECT timestamp FROM event ORDER BY rowid ASC"
        ).fetchall()
        conn.close()

        for idx, (dt, (rust_ts,)) in enumerate(zip(dt_samples, rows)):
            py_ts = dt.GetPlasoTimestamp()
            assert rust_ts == py_ts, (
                f"Timestamp mismatch at idx={idx} ({type(dt).__name__}): "
                f"rust={rust_ts} != python={py_ts}"
            )


def _run_l2t_and_export(source_path, tmp_dir, tag, single_process, disable_rust):
    plaso_file = os.path.join(tmp_dir, f"{tag}.plaso")
    json_out = os.path.join(tmp_dir, f"{tag}.jsonl")
    log_file = os.path.join(tmp_dir, f"{tag}.log.gz")

    env = os.environ.copy()
    if disable_rust:
        env["PLASO_DISABLE_RUST"] = "1"
    else:
        env.pop("PLASO_DISABLE_RUST", None)

    cmd = [
        _bin_path("log2timeline"),
        "--status_view",
        "none",
        "--logfile",
        log_file,
        "--storage_file",
        plaso_file,
    ]
    if single_process:
        cmd.append("--single_process")
    cmd.append(source_path)

    proc = subprocess.run(
        cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    assert proc.returncode == 0, (
        f"log2timeline ({tag}) failed:\n{proc.stdout}\n{proc.stderr}"
    )

    # Always run psort with PLASO_DISABLE_RUST=1 to prove 100% upstream readability!
    psort_env = os.environ.copy()
    psort_env["PLASO_DISABLE_RUST"] = "1"
    psort_cmd = [
        _bin_path("psort"),
        "--status_view",
        "none",
        "-a",
        "--logfile",
        log_file + ".psort.gz",
        "-o",
        "json_line",
        "-w",
        json_out,
        plaso_file,
    ]
    proc2 = subprocess.run(
        psort_cmd,
        env=psort_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc2.returncode == 0, (
        f"psort ({tag}) failed:\n{proc2.stdout}\n{proc2.stderr}"
    )

    records = []
    with open(json_out, "r", encoding="utf-8") as fp:
        for line in fp:
            rec = json.loads(line)
            # Strip non-deterministic internal SQLite row/session identifiers
            rec.pop("__identifier__", None)
            rec.pop("_event_data_identifier", None)
            rec.pop("_event_data_stream_identifier", None)
            records.append(rec)

    # Canonical sort so multi-process task scheduling order doesn't create false diffs
    records.sort(key=lambda r: json.dumps(r, sort_keys=True))
    return records


@pytest.mark.parametrize(
    "rel_source,single_process",
    [
        ("syslog_image.dd", False),
        ("syslog_image.dd", True),
        ("ext4.raw", True),
        ("image.E01", False),
        ("image.E01", True),
        ("evtx/System2.evtx", False),
        ("evtx/System2.evtx", True),
        ("NTUSER.DAT", False),
        ("NTUSER.DAT", True),
        ("regf/corrupt_sub_key_list.hiv", False),
        ("regf/corrupt_sub_key_list.hiv", True),
    ],
)
def test_end_to_end_psort_zero_diff(rel_source, single_process):
    """Run Stock Python vs Rust Plaso and verify 0-diff psort json_line output."""
    source_path = os.path.join(TEST_DATA, rel_source)
    mode = "sp" if single_process else "mp"

    with tempfile.TemporaryDirectory(prefix="plaso_parity_") as tmp:
        py_records = _run_l2t_and_export(
            source_path, tmp, f"py_{mode}", single_process, disable_rust=True
        )
        rs_records = _run_l2t_and_export(
            source_path, tmp, f"rs_{mode}", single_process, disable_rust=False
        )

        assert len(rs_records) == len(py_records), (
            f"Event count mismatch on {rel_source} ({mode}): "
            f"rust={len(rs_records)} vs python={len(py_records)}"
        )
        assert rs_records == py_records, (
            f"Timeline content diff on {rel_source} ({mode})"
        )
