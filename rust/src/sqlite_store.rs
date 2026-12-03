//! High-throughput batched `rusqlite` storage engine for Plaso `.plaso` SQLite files.
//!
//! Owns the single SQLite connection for a storage file behind an uncontended `Mutex`
//! so `RustSQLiteStore` is `Send + Sync` (compatible with PyO3 and GIL-released batch
//! flushes) with zero SQLite lock contention between generic `acstore` queries and
//! Rust-accelerated batch operations on `event_data` and `event`.

use crate::serializer::{compress_zlib_bytes, decompress_zlib_bytes, DEFAULT_ZLIB_LEVEL};
use crate::timeliner::{GeneratedEventRow, RustTimelinerConfig, TimelineEventDataResult};
use pyo3::buffer::PyBuffer;
use pyo3::exceptions::PyOSError;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyByteArray, PyBytes, PyFloat, PyInt, PyList, PyString, PyTuple};
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{params_from_iter, Connection, OpenFlags};
use serde_json::{Map, Value as JsonValue};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

pub(crate) const EVENT_DATA_BATCH_SIZE: usize = 2000;
pub(crate) const EVENT_BATCH_SIZE: usize = 4000;

/// Convert a Python parameter object into a `rusqlite::types::Value`.
fn py_to_sql_value(obj: &Bound<'_, PyAny>) -> PyResult<SqlValue> {
    if obj.is_none() {
        return Ok(SqlValue::Null);
    }
    if obj.is_exact_instance_of::<PyBool>() {
        let b: bool = obj.extract()?;
        return Ok(SqlValue::Integer(if b { 1 } else { 0 }));
    }
    if obj.is_exact_instance_of::<PyInt>() {
        let i: i64 = obj.extract()?;
        return Ok(SqlValue::Integer(i));
    }
    if obj.is_exact_instance_of::<PyFloat>() {
        let f: f64 = obj.extract()?;
        return Ok(SqlValue::Real(f));
    }
    if obj.is_exact_instance_of::<PyString>() {
        let s = obj.downcast::<PyString>()?.to_str()?;
        return Ok(SqlValue::Text(s.to_owned()));
    }
    if obj.is_exact_instance_of::<PyBytes>() {
        let b = obj.downcast::<PyBytes>()?.as_bytes();
        return Ok(SqlValue::Blob(b.to_vec()));
    }
    if obj.is_exact_instance_of::<PyByteArray>() {
        let b = obj.downcast::<PyByteArray>()?.to_vec();
        return Ok(SqlValue::Blob(b));
    }
    // Support memoryview / sqlite3.Binary
    if let Ok(buf) = PyBuffer::<u8>::get(obj) {
        let slice = buf
            .to_vec(obj.py())
            .map_err(|e| PyOSError::new_err(format!("Buffer error: {}", e)))?;
        return Ok(SqlValue::Blob(slice));
    }
    if obj.is_instance_of::<PyBool>() {
        let b: bool = obj.extract()?;
        return Ok(SqlValue::Integer(if b { 1 } else { 0 }));
    }
    if obj.is_instance_of::<PyInt>() {
        let i: i64 = obj.extract()?;
        return Ok(SqlValue::Integer(i));
    }
    if obj.is_instance_of::<PyFloat>() {
        let f: f64 = obj.extract()?;
        return Ok(SqlValue::Real(f));
    }
    if obj.is_instance_of::<PyString>() {
        let s: String = obj.extract()?;
        return Ok(SqlValue::Text(s));
    }
    Err(PyOSError::new_err(format!(
        "Unsupported SQLite parameter type: {}",
        obj.get_type().name()?
    )))
}

fn sql_ref_to_py<'py>(py: Python<'py>, val: ValueRef<'_>) -> PyResult<Bound<'py, PyAny>> {
    match val {
        ValueRef::Null => Ok(py.None().into_bound(py)),
        ValueRef::Integer(i) => Ok(i.into_pyobject(py)?.into_any()),
        ValueRef::Real(f) => Ok(f.into_pyobject(py)?.into_any()),
        ValueRef::Text(bytes) => {
            let s = std::str::from_utf8(bytes)
                .map_err(|e| PyOSError::new_err(format!("Invalid UTF-8 in SQLite TEXT: {}", e)))?;
            Ok(PyString::new(py, s).into_any())
        }
        ValueRef::Blob(bytes) => Ok(PyBytes::new(py, bytes).into_any()),
    }
}

/// Statistics and rare fallback rows returned from Rust single-process timelining.
#[pyclass]
pub struct TimelineBatchResult {
    #[pyo3(get)]
    pub processed_event_data: usize,
    #[pyo3(get)]
    pub produced_events: usize,
    #[pyo3(get)]
    pub data_types_counts: HashMap<String, usize>,
    #[pyo3(get)]
    pub parsers_counts: HashMap<String, usize>,
    pub fallback_rows: Vec<(i64, Vec<u8>)>,
}

#[pymethods]
impl TimelineBatchResult {
    pub fn get_fallback_rows<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Vec<(i64, Bound<'py, PyBytes>)>> {
        let mut out = Vec::with_capacity(self.fallback_rows.len());
        for (rowid, bytes) in &self.fallback_rows {
            out.push((*rowid, PyBytes::new(py, bytes)));
        }
        Ok(out)
    }
}

pub(crate) struct StoreInner {
    pub(crate) conn: Option<Connection>,
    pub(crate) compress_zlib: bool,
    pub(crate) zlib_level: u32,
    pub(crate) pending_event_data: Vec<Vec<u8>>,
    pub(crate) pending_events: Vec<GeneratedEventRow>,
    pub(crate) has_event_data_table: bool,
    pub(crate) has_event_table: bool,
}

impl StoreInner {
    pub(crate) fn ensure_event_data_table(&mut self) -> Result<(), rusqlite::Error> {
        if self.has_event_data_table {
            return Ok(());
        }
        let col_type = if self.compress_zlib { "BLOB" } else { "TEXT" };
        let sql = format!(
            "CREATE TABLE IF NOT EXISTS event_data (_identifier INTEGER PRIMARY KEY AUTOINCREMENT, _data {});",
            col_type
        );
        if let Some(conn) = self.conn.as_mut() {
            conn.execute(&sql, [])?;
        }
        self.has_event_data_table = true;
        Ok(())
    }

    pub(crate) fn ensure_event_table(&mut self) -> Result<(), rusqlite::Error> {
        if self.has_event_table {
            return Ok(());
        }
        let sql = "CREATE TABLE IF NOT EXISTS event (\
            _identifier INTEGER PRIMARY KEY AUTOINCREMENT, \
            _event_data_identifier TEXT, \
            date_time TEXT, \
            timestamp INTEGER, \
            timestamp_desc TEXT);";
        if let Some(conn) = self.conn.as_mut() {
            conn.execute(sql, [])?;
        }
        self.has_event_table = true;
        Ok(())
    }

    pub(crate) fn flush_event_data(&mut self) -> Result<(), rusqlite::Error> {
        if self.pending_event_data.is_empty() {
            return Ok(());
        }
        self.ensure_event_data_table()?;
        let batch = std::mem::take(&mut self.pending_event_data);
        let conn = match self.conn.as_mut() {
            Some(c) => c,
            None => return Ok(()),
        };
        let tx = conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare_cached("INSERT INTO event_data (_data) VALUES (?1)")?;
            for blob in &batch {
                stmt.execute([blob.as_slice()])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn flush_events(&mut self) -> Result<(), rusqlite::Error> {
        if self.pending_events.is_empty() {
            return Ok(());
        }
        self.ensure_event_table()?;
        let batch = std::mem::take(&mut self.pending_events);
        let conn = match self.conn.as_mut() {
            Some(c) => c,
            None => return Ok(()),
        };
        let tx = conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO event (_event_data_identifier, date_time, timestamp, timestamp_desc) \
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for ev in &batch {
                stmt.execute(rusqlite::params![
                    ev.event_data_identifier,
                    ev.date_time_json,
                    ev.timestamp,
                    ev.timestamp_desc
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn flush_all(&mut self) -> Result<(), rusqlite::Error> {
        self.flush_event_data()?;
        self.flush_events()?;
        Ok(())
    }
}

/// Rust-backed SQLite connection and batched writer for Plaso storage files.
#[pyclass]
pub struct RustSQLiteStore {
    pub(crate) inner: Mutex<StoreInner>,
}

#[pymethods]
impl RustSQLiteStore {
    #[new]
    #[pyo3(signature = (path, read_only=true, compress_zlib=true, zlib_level=DEFAULT_ZLIB_LEVEL))]
    pub fn open(
        path: &str,
        read_only: bool,
        compress_zlib: bool,
        zlib_level: u32,
    ) -> PyResult<Self> {
        let flags = if read_only {
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX
        } else {
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
        };

        let conn = Connection::open_with_flags(path, flags)
            .map_err(|e| PyOSError::new_err(format!("Unable to open SQLite store: {}", e)))?;

        conn.execute_batch(
            "PRAGMA journal_mode=MEMORY;\n\
             PRAGMA synchronous=OFF;\n\
             PRAGMA temp_store=MEMORY;\n\
             PRAGMA cache_size=-65536;",
        )
        .map_err(|e| PyOSError::new_err(format!("Unable to configure SQLite PRAGMAs: {}", e)))?;

        Ok(Self {
            inner: Mutex::new(StoreInner {
                conn: Some(conn),
                compress_zlib,
                zlib_level,
                pending_event_data: Vec::with_capacity(EVENT_DATA_BATCH_SIZE),
                pending_events: Vec::with_capacity(EVENT_BATCH_SIZE),
                has_event_data_table: false,
                has_event_table: false,
            }),
        })
    }

    pub fn set_compression(&self, compress_zlib: bool, zlib_level: u32) -> PyResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| PyOSError::new_err("SQLite store mutex poisoned"))?;
        guard.compress_zlib = compress_zlib;
        guard.zlib_level = zlib_level;
        Ok(())
    }

    pub fn enqueue_event_data_blob(&self, py: Python<'_>, blob: &[u8]) -> PyResult<()> {
        let data = blob.to_vec();
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| PyOSError::new_err("SQLite store mutex poisoned"))?;
        guard.pending_event_data.push(data);
        if guard.pending_event_data.len() >= EVENT_DATA_BATCH_SIZE {
            drop(guard);
            py.allow_threads(|| -> Result<(), String> {
                let mut g = self
                    .inner
                    .lock()
                    .map_err(|_| "SQLite store mutex poisoned".to_owned())?;
                g.flush_event_data()
                    .map_err(|e| format!("SQLite flush error: {}", e))
            })
            .map_err(PyOSError::new_err)?;
        }
        Ok(())
    }

    /// Serialize an `EventData` container and enqueue directly into the batched SQLite
    /// write buffer in a single FFI call (zero Python `bytes` allocation).
    /// Returns `(raw_len, stored_len)`.
    #[pyo3(signature = (container, dt_base_cls, ident_cls, fallback_to_json))]
    pub fn serialize_and_enqueue_event_data(
        &self,
        py: Python<'_>,
        container: &Bound<'_, PyAny>,
        dt_base_cls: &Bound<'_, PyAny>,
        ident_cls: &Bound<'_, PyAny>,
        fallback_to_json: &Bound<'_, PyAny>,
    ) -> PyResult<(usize, usize)> {
        let (compress_zlib, zlib_level) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| PyOSError::new_err("SQLite store mutex poisoned"))?;
            (guard.compress_zlib, guard.zlib_level)
        };

        let (blob, raw_len) = crate::serializer::serialize_container_vec(
            container,
            dt_base_cls,
            ident_cls,
            fallback_to_json,
            compress_zlib,
            zlib_level,
        )?;
        let stored_len = if compress_zlib { blob.len() } else { 0 };

        let needs_flush = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| PyOSError::new_err("SQLite store mutex poisoned"))?;
            guard.pending_event_data.push(blob);
            guard.pending_event_data.len() >= EVENT_DATA_BATCH_SIZE
        };

        if needs_flush {
            py.allow_threads(|| -> Result<(), String> {
                let mut g = self
                    .inner
                    .lock()
                    .map_err(|_| "SQLite store mutex poisoned".to_owned())?;
                g.flush_event_data()
                    .map_err(|e| format!("SQLite flush error: {}", e))
            })
            .map_err(PyOSError::new_err)?;
        }
        Ok((raw_len, stored_len))
    }

    pub fn enqueue_event_row(
        &self,
        py: Python<'_>,
        event_data_identifier: String,
        date_time_json: String,
        timestamp: i64,
        timestamp_desc: String,
    ) -> PyResult<()> {
        let row = GeneratedEventRow {
            event_data_identifier,
            date_time_json,
            timestamp,
            timestamp_desc,
        };
        py.allow_threads(|| -> Result<(), String> {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "SQLite store mutex poisoned".to_owned())?;
            guard.pending_events.push(row);
            if guard.pending_events.len() >= EVENT_BATCH_SIZE {
                guard
                    .flush_events()
                    .map_err(|e| format!("SQLite event flush error: {}", e))?;
            }
            Ok(())
        })
        .map_err(PyOSError::new_err)
    }

    pub fn flush_all(&self, py: Python<'_>) -> PyResult<()> {
        py.allow_threads(|| -> Result<(), String> {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "SQLite store mutex poisoned".to_owned())?;
            guard
                .flush_all()
                .map_err(|e| format!("SQLite flush error: {}", e))
        })
        .map_err(PyOSError::new_err)
    }

    pub fn flush_event_data(&self, py: Python<'_>) -> PyResult<()> {
        py.allow_threads(|| -> Result<(), String> {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "SQLite store mutex poisoned".to_owned())?;
            guard
                .flush_event_data()
                .map_err(|e| format!("SQLite flush error: {}", e))
        })
        .map_err(PyOSError::new_err)
    }

    #[pyo3(signature = (sql, params=None))]
    pub fn execute_query<'py>(
        &self,
        py: Python<'py>,
        sql: &str,
        params: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Vec<Bound<'py, PyTuple>>> {
        let mut sql_params: Vec<SqlValue> = Vec::new();
        if let Some(p) = params {
            if let Ok(list) = p.downcast::<PyList>() {
                sql_params.reserve(list.len());
                for item in list.iter() {
                    sql_params.push(py_to_sql_value(&item)?);
                }
            } else if let Ok(tuple) = p.downcast::<PyTuple>() {
                sql_params.reserve(tuple.len());
                for item in tuple.iter() {
                    sql_params.push(py_to_sql_value(&item)?);
                }
            } else {
                for item in p.try_iter()? {
                    sql_params.push(py_to_sql_value(&item?)?);
                }
            }
        }

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| PyOSError::new_err("SQLite store mutex poisoned"))?;

        if !guard.pending_event_data.is_empty() || !guard.pending_events.is_empty() {
            guard
                .flush_all()
                .map_err(|e| PyOSError::new_err(format!("SQLite flush error: {}", e)))?;
        }

        let conn = guard
            .conn
            .as_mut()
            .ok_or_else(|| PyOSError::new_err("SQLite store is closed."))?;

        let mut stmt = conn
            .prepare_cached(sql)
            .map_err(|e| PyOSError::new_err(format!("Unable to prepare SQL query: {}", e)))?;

        let col_count = stmt.column_count();
        if col_count == 0 {
            stmt.execute(params_from_iter(sql_params.iter()))
                .map_err(|e| PyOSError::new_err(format!("Unable to execute SQL query: {}", e)))?;
            return Ok(Vec::new());
        }

        let mut rows_out: Vec<Bound<'py, PyTuple>> = Vec::new();
        let mut rows = stmt
            .query(params_from_iter(sql_params.iter()))
            .map_err(|e| PyOSError::new_err(format!("Unable to execute SQL query: {}", e)))?;

        while let Some(row) = rows
            .next()
            .map_err(|e| PyOSError::new_err(format!("Unable to fetch SQL row: {}", e)))?
        {
            let mut vals: Vec<Bound<'py, PyAny>> = Vec::with_capacity(col_count);
            for i in 0..col_count {
                let vr = row
                    .get_ref(i)
                    .map_err(|e| PyOSError::new_err(format!("Unable to read column: {}", e)))?;
                vals.push(sql_ref_to_py(py, vr)?);
            }
            rows_out.push(PyTuple::new(py, vals)?);
        }

        Ok(rows_out)
    }

    pub fn read_event_data_chunk<'py>(
        &self,
        py: Python<'py>,
        start_rowid: i64,
        limit: usize,
        is_zlib: bool,
    ) -> PyResult<Vec<(i64, Bound<'py, PyBytes>)>> {
        let rows: Vec<(i64, Vec<u8>)> = py
            .allow_threads(|| -> Result<Vec<(i64, Vec<u8>)>, String> {
                let mut guard = self
                    .inner
                    .lock()
                    .map_err(|_| "SQLite store mutex poisoned".to_owned())?;
                guard
                    .flush_event_data()
                    .map_err(|e| format!("Flush error: {}", e))?;
                let conn = guard
                    .conn
                    .as_ref()
                    .ok_or_else(|| "SQLite store is closed.".to_owned())?;
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT rowid, _data FROM event_data WHERE rowid >= ?1 ORDER BY rowid ASC LIMIT ?2",
                    )
                    .map_err(|e| format!("SQL prepare error: {}", e))?;
                let mut result = Vec::with_capacity(limit.min(2048));
                let mut rows = stmt
                    .query(rusqlite::params![start_rowid, limit as i64])
                    .map_err(|e| format!("SQL query error: {}", e))?;
                while let Some(row) = rows.next().map_err(|e| format!("Row error: {}", e))? {
                    let rowid: i64 = row.get(0).map_err(|e| format!("Col 0 error: {}", e))?;
                    let blob: Vec<u8> = match row
                        .get_ref(1)
                        .map_err(|e| format!("Col 1 error: {}", e))?
                    {
                        ValueRef::Blob(b) => b.to_vec(),
                        ValueRef::Text(t) => t.to_vec(),
                        _ => continue,
                    };
                    let raw = if is_zlib {
                        decompress_zlib_bytes(&blob)
                            .map_err(|e| format!("zlib decompress error: {}", e))?
                    } else {
                        blob
                    };
                    result.push((rowid, raw));
                }
                Ok(result)
            })
            .map_err(PyOSError::new_err)?;

        let mut py_out = Vec::with_capacity(rows.len());
        for (rowid, raw) in rows {
            py_out.push((rowid, PyBytes::new(py, &raw)));
        }
        Ok(py_out)
    }

    pub fn timeline_stored_event_data(
        &self,
        py: Python<'_>,
        start_rowid: i64,
        is_zlib: bool,
        timeliner_config: &RustTimelinerConfig,
        non_utc_stream_ids: HashSet<String>,
    ) -> PyResult<TimelineBatchResult> {
        let cfg = timeliner_config.clone();
        py.allow_threads(|| -> Result<TimelineBatchResult, String> {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "SQLite store mutex poisoned".to_owned())?;
            guard
                .flush_all()
                .map_err(|e| format!("Flush error: {}", e))?;
            guard
                .ensure_event_table()
                .map_err(|e| format!("Create event table error: {}", e))?;

            let mut processed_event_data: usize = 0;
            let mut produced_events: usize = 0;
            let mut data_types_counts: HashMap<String, usize> = HashMap::new();
            let mut parsers_counts: HashMap<String, usize> = HashMap::new();
            let mut fallback_rows: Vec<(i64, Vec<u8>)> = Vec::new();

            let mut cursor_rowid = start_rowid;
            let chunk_size: i64 = 2000;

            loop {
                let mut chunk: Vec<(i64, Vec<u8>)> = Vec::with_capacity(chunk_size as usize);
                {
                    let conn = guard
                        .conn
                        .as_ref()
                        .ok_or_else(|| "SQLite store is closed.".to_owned())?;
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT rowid, _data FROM event_data WHERE rowid >= ?1 ORDER BY rowid ASC LIMIT ?2",
                        )
                        .map_err(|e| format!("SQL prepare error: {}", e))?;
                    let mut rows = stmt
                        .query(rusqlite::params![cursor_rowid, chunk_size])
                        .map_err(|e| format!("SQL query error: {}", e))?;
                    while let Some(row) = rows.next().map_err(|e| format!("Row error: {}", e))? {
                        let rowid: i64 = row.get(0).map_err(|e| format!("Col 0 error: {}", e))?;
                        let blob: Vec<u8> = match row
                            .get_ref(1)
                            .map_err(|e| format!("Col 1 error: {}", e))?
                        {
                            ValueRef::Blob(b) => b.to_vec(),
                            ValueRef::Text(t) => t.to_vec(),
                            _ => continue,
                        };
                        chunk.push((rowid, blob));
                    }
                }

                if chunk.is_empty() {
                    break;
                }
                cursor_rowid = chunk.last().unwrap().0 + 1;

                for (rowid, blob) in chunk {
                    processed_event_data += 1;
                    let raw = if is_zlib {
                        decompress_zlib_bytes(&blob)
                            .map_err(|e| format!("zlib decompress error: {}", e))?
                    } else {
                        blob
                    };

                    let parsed: JsonValue = match serde_json::from_slice(&raw) {
                        Ok(v) => v,
                        Err(_) => {
                            fallback_rows.push((rowid, raw));
                            continue;
                        }
                    };
                    let obj: &Map<String, JsonValue> = match parsed.as_object() {
                        Some(m) => m,
                        None => {
                            fallback_rows.push((rowid, raw));
                            continue;
                        }
                    };

                    let stream_has_non_utc = obj
                        .get("_event_data_stream_identifier")
                        .and_then(JsonValue::as_str)
                        .map(|s| non_utc_stream_ids.contains(s))
                        .unwrap_or(false);
                    let allow_utc = cfg.default_utc_local_time && !stream_has_non_utc;

                    match cfg.timeline_event_data_json(rowid, obj, allow_utc) {
                        TimelineEventDataResult::Handled {
                            events,
                            data_type,
                            parser_name,
                        } => {
                            let n = events.len();
                            if n > 0 {
                                produced_events += n;
                                *data_types_counts.entry(data_type).or_insert(0) += n;
                                if let Some(pn) = parser_name {
                                    *parsers_counts.entry(pn).or_insert(0) += n;
                                }
                                guard.pending_events.extend(events);
                                if guard.pending_events.len() >= EVENT_BATCH_SIZE {
                                    guard
                                        .flush_events()
                                        .map_err(|e| format!("Event flush error: {}", e))?;
                                }
                            }
                        }
                        TimelineEventDataResult::Fallback => {
                            fallback_rows.push((rowid, raw));
                        }
                    }
                }
            }

            guard
                .flush_events()
                .map_err(|e| format!("Final event flush error: {}", e))?;

            Ok(TimelineBatchResult {
                processed_event_data,
                produced_events,
                data_types_counts,
                parsers_counts,
                fallback_rows,
            })
        })
        .map_err(PyOSError::new_err)
    }

    pub fn commit(&self, py: Python<'_>) -> PyResult<()> {
        py.allow_threads(|| -> Result<(), String> {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "SQLite store mutex poisoned".to_owned())?;
            guard
                .flush_all()
                .map_err(|e| format!("SQLite commit error: {}", e))
        })
        .map_err(PyOSError::new_err)
    }

    pub fn close(&self, py: Python<'_>) -> PyResult<()> {
        py.allow_threads(|| -> Result<(), String> {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "SQLite store mutex poisoned".to_owned())?;
            guard
                .flush_all()
                .map_err(|e| format!("Flush on close error: {}", e))?;
            if let Some(conn) = guard.conn.take() {
                conn.close()
                    .map_err(|(_, e)| format!("SQLite close error: {}", e))?;
            }
            Ok(())
        })
        .map_err(PyOSError::new_err)
    }
}

pub(crate) fn maybe_compress_for_master(
    raw_json: &[u8],
    compress_zlib: bool,
    zlib_level: u32,
) -> Result<Vec<u8>, String> {
    if compress_zlib {
        compress_zlib_bytes(raw_json, zlib_level).map_err(|e| format!("zlib compress error: {}", e))
    } else {
        Ok(raw_json.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rusqlite_batch_insert_and_read() {
        let dir = std::env::temp_dir();
        let path = dir.join("plaso_rust_unit_store_test.sqlite");
        let _ = std::fs::remove_file(&path);

        let store = RustSQLiteStore::open(path.to_str().unwrap(), false, true, 3).unwrap();
        {
            let mut guard = store.inner.lock().unwrap();
            guard.ensure_event_data_table().unwrap();
            let payload = br#"{"__type__":"AttributeContainer","__container_type__":"event_data","data_type":"fs:stat"}"#;
            let comp = compress_zlib_bytes(payload, 3).unwrap();
            guard.pending_event_data.push(comp);
            guard.flush_event_data().unwrap();

            let count: i64 = guard
                .conn
                .as_ref()
                .unwrap()
                .query_row("SELECT COUNT(*) FROM event_data", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 1);
        }

        let _ = std::fs::remove_file(&path);
    }
}
