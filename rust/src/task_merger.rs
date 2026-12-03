//! Zero-roundtrip multi-process task `event_data` merger in Rust.

use crate::serializer::decompress_zlib_bytes;
use crate::sqlite_store::{
    maybe_compress_for_master, RustSQLiteStore, EVENT_BATCH_SIZE, EVENT_DATA_BATCH_SIZE,
};
use crate::timeliner::{RustTimelinerConfig, TimelineEventDataResult};
use pyo3::exceptions::PyOSError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, Value as JsonValue};
use std::collections::{HashMap, HashSet};

#[pyclass]
pub struct TaskMergeResult {
    #[pyo3(get)]
    pub merged_event_data: usize,
    #[pyo3(get)]
    pub produced_events: usize,
    #[pyo3(get)]
    pub next_event_data_seq: i64,
    #[pyo3(get)]
    pub next_event_seq: i64,
    #[pyo3(get)]
    pub data_types_counts: HashMap<String, usize>,
    #[pyo3(get)]
    pub parsers_counts: HashMap<String, usize>,
    #[pyo3(get)]
    pub error_messages: Vec<String>,
    pub fallback_rows: Vec<(i64, String, Vec<u8>)>,
}

#[pymethods]
impl TaskMergeResult {
    pub fn get_fallback_rows<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Vec<(i64, String, Bound<'py, PyBytes>)>> {
        let mut out = Vec::with_capacity(self.fallback_rows.len());
        for (rowid, stream_id, bytes) in &self.fallback_rows {
            out.push((*rowid, stream_id.clone(), PyBytes::new(py, bytes)));
        }
        Ok(out)
    }
}

#[pyfunction]
#[pyo3(signature = (master_store, task_db_path, start_event_data_seq, start_event_seq, stream_id_map, timeliner_config, non_utc_master_stream_ids))]
pub fn merge_task_event_data(
    py: Python<'_>,
    master_store: &RustSQLiteStore,
    task_db_path: &str,
    start_event_data_seq: i64,
    start_event_seq: i64,
    stream_id_map: HashMap<String, String>,
    timeliner_config: &RustTimelinerConfig,
    non_utc_master_stream_ids: HashSet<String>,
) -> PyResult<TaskMergeResult> {
    let cfg = timeliner_config.clone();
    let task_path = task_db_path.to_owned();

    py.allow_threads(|| -> Result<TaskMergeResult, String> {
        let task_conn = Connection::open_with_flags(
            &task_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("Unable to open task SQLite {}: {}", task_path, e))?;

        let has_table: bool = task_conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='event_data'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|c| c > 0)
            .unwrap_or(false);

        if !has_table {
            return Ok(TaskMergeResult {
                merged_event_data: 0,
                produced_events: 0,
                next_event_data_seq: start_event_data_seq,
                next_event_seq: start_event_seq,
                data_types_counts: HashMap::new(),
                parsers_counts: HashMap::new(),
                error_messages: Vec::new(),
                fallback_rows: Vec::new(),
            });
        }

        let task_compression: String = task_conn
            .query_row(
                "SELECT value FROM metadata WHERE key = 'compression_format'",
                [],
                |r| r.get::<_, String>(0),
            )
            .unwrap_or_else(|_| "zlib".to_owned());
        let task_is_zlib = task_compression == "zlib";

        let mut guard = master_store
            .inner
            .lock()
            .map_err(|_| "Master SQLite store mutex poisoned".to_owned())?;

        guard
            .ensure_event_data_table()
            .map_err(|e| format!("Master ensure event_data table error: {}", e))?;
        guard
            .ensure_event_table()
            .map_err(|e| format!("Master ensure event table error: {}", e))?;

        let master_compress = guard.compress_zlib;
        let master_zlib_level = guard.zlib_level;

        let mut merged_event_data: usize = 0;
        let mut produced_events: usize = 0;
        let mut cur_event_data_seq = start_event_data_seq;
        let mut cur_event_seq = start_event_seq;
        let mut data_types_counts: HashMap<String, usize> = HashMap::new();
        let mut parsers_counts: HashMap<String, usize> = HashMap::new();
        let mut error_messages: Vec<String> = Vec::new();
        let mut fallback_rows: Vec<(i64, String, Vec<u8>)> = Vec::new();

        let mut stmt = task_conn
            .prepare("SELECT rowid, _data FROM event_data ORDER BY rowid ASC")
            .map_err(|e| format!("Task SELECT event_data error: {}", e))?;

        let mut rows = stmt
            .query([])
            .map_err(|e| format!("Task query error: {}", e))?;

        while let Some(row) = rows
            .next()
            .map_err(|e| format!("Task row fetch error: {}", e))?
        {
            let task_rowid: i64 = row.get(0).map_err(|e| format!("Task rowid error: {}", e))?;
            let blob: Vec<u8> = match row
                .get_ref(1)
                .map_err(|e| format!("Task _data error: {}", e))?
            {
                ValueRef::Blob(b) => b.to_vec(),
                ValueRef::Text(t) => t.to_vec(),
                _ => continue,
            };

            let raw_json = if task_is_zlib {
                decompress_zlib_bytes(&blob)
                    .map_err(|e| format!("Task zlib decompress error: {}", e))?
            } else {
                blob
            };

            let mut parsed: JsonValue = serde_json::from_slice(&raw_json)
                .map_err(|e| format!("Task JSON parse error: {}", e))?;
            let obj: &mut Map<String, JsonValue> = parsed
                .as_object_mut()
                .ok_or_else(|| "Task event_data JSON is not an object".to_owned())?;

            let mut remapped_stream_id = String::new();
            let mut modified_json = false;

            if let Some(old_stream_id) = obj
                .get("_event_data_stream_identifier")
                .and_then(JsonValue::as_str)
                .map(|s| s.to_owned())
            {
                if !old_stream_id.is_empty() {
                    if let Some(new_stream_id) = stream_id_map.get(&old_stream_id) {
                        remapped_stream_id = new_stream_id.clone();
                        if new_stream_id != &old_stream_id {
                            obj.insert(
                                "_event_data_stream_identifier".to_owned(),
                                JsonValue::String(new_stream_id.clone()),
                            );
                            modified_json = true;
                        }
                    } else {
                        error_messages.push(format!(
                            "Unable to merge event_data attribute container: event_data.{} \
                             since corresponding event data stream: {} could not be found.",
                            task_rowid, old_stream_id
                        ));
                        continue;
                    }
                }
            }

            cur_event_data_seq += 1;
            let master_rowid = cur_event_data_seq;
            merged_event_data += 1;

            let final_raw_json = if modified_json {
                serde_json::to_vec(&parsed)
                    .map_err(|e| format!("JSON re-encode error: {}", e))?
            } else {
                raw_json
            };

            let stored_blob =
                maybe_compress_for_master(&final_raw_json, master_compress, master_zlib_level)?;
            guard.pending_event_data.push(stored_blob);
            if guard.pending_event_data.len() >= EVENT_DATA_BATCH_SIZE {
                guard
                    .flush_event_data()
                    .map_err(|e| format!("Master event_data flush error: {}", e))?;
            }

            let stream_has_non_utc = !remapped_stream_id.is_empty()
                && non_utc_master_stream_ids.contains(&remapped_stream_id);
            let allow_utc = cfg.default_utc_local_time && !stream_has_non_utc;

            let obj_ref = parsed.as_object().unwrap();
            match cfg.timeline_event_data_json(master_rowid, obj_ref, allow_utc) {
                TimelineEventDataResult::Handled {
                    events,
                    data_type,
                    parser_name,
                } => {
                    let n = events.len();
                    if n > 0 {
                        produced_events += n;
                        cur_event_seq += n as i64;
                        *data_types_counts.entry(data_type).or_insert(0) += n;
                        if let Some(pn) = parser_name {
                            *parsers_counts.entry(pn).or_insert(0) += n;
                        }
                        guard.pending_events.extend(events);
                        if guard.pending_events.len() >= EVENT_BATCH_SIZE {
                            guard
                                .flush_events()
                                .map_err(|e| format!("Master event flush error: {}", e))?;
                        }
                    }
                }
                TimelineEventDataResult::Fallback => {
                    fallback_rows.push((master_rowid, remapped_stream_id, final_raw_json));
                }
            }
        }

        if !fallback_rows.is_empty() {
            guard
                .flush_all()
                .map_err(|e| format!("Master flush error: {}", e))?;
        }

        Ok(TaskMergeResult {
            merged_event_data,
            produced_events,
            next_event_data_seq: cur_event_data_seq,
            next_event_seq: cur_event_seq,
            data_types_counts,
            parsers_counts,
            error_messages,
            fallback_rows,
        })
    })
    .map_err(PyOSError::new_err)
}
