//! PyO3 Rust acceleration module (`plaso._rust`) for Plaso.

pub mod hashing;
pub mod serializer;
pub mod sqlite_store;
pub mod task_merger;
pub mod timeliner;

use pyo3::prelude::*;

#[pymodule]
fn _plaso_rust(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(hashing::calculate_event_values_hash, m)?)?;
    m.add_function(wrap_pyfunction!(serializer::compress_zlib, m)?)?;
    m.add_function(wrap_pyfunction!(serializer::decompress_zlib, m)?)?;
    m.add_function(wrap_pyfunction!(serializer::serialize_container, m)?)?;
    m.add_function(wrap_pyfunction!(serializer::deserialize_event_data, m)?)?;
    m.add_function(wrap_pyfunction!(task_merger::merge_task_event_data, m)?)?;

    m.add_class::<sqlite_store::RustSQLiteStore>()?;
    m.add_class::<sqlite_store::TimelineBatchResult>()?;
    m.add_class::<task_merger::TaskMergeResult>()?;
    m.add_class::<timeliner::RustTimelinerConfig>()?;

    Ok(())
}
