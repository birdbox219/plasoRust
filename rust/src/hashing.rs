//! Rust implementation of Plaso's `CalculateEventValuesHash` (exact MD5 parity).

use md5::{Digest, Md5};
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PySequence, PyString};

const SKIPPED_ATTRS: &[&str] = &[
    "_corrupted",
    "_event_data_stream_identifier",
    "_event_values_hash",
    "_parser_chain",
    "_recovered",
    "data_type",
];

fn is_skipped_attr(name: &str) -> bool {
    SKIPPED_ATTRS.contains(&name)
}

/// Core pure-Rust MD5 formatter for unit tests and hashing.
pub fn hash_attribute_strings<S: AsRef<str>>(attrs: &[S]) -> String {
    let mut hasher = Md5::new();
    for (idx, item) in attrs.iter().enumerate() {
        if idx > 0 {
            hasher.update(b", ");
        }
        hasher.update(item.as_ref().as_bytes());
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{:02x}", b);
    }
    hex
}

/// Calculate the exact MD5 event values hash matching
/// `plaso.containers.events.CalculateEventValuesHash`.
#[pyfunction]
#[pyo3(signature = (event_data, dt_base_class, stream_attributes=None))]
pub fn calculate_event_values_hash(
    py: Python<'_>,
    event_data: &Bound<'_, PyAny>,
    dt_base_class: &Bound<'_, PyAny>,
    stream_attributes: Option<&Bound<'_, PyList>>,
) -> PyResult<String> {
    let data_type_obj = event_data.getattr("data_type")?;
    let data_type: String = data_type_obj.extract()?;

    let dict_obj = event_data.getattr("__dict__")?;
    let dict = dict_obj.downcast::<PyDict>()?;

    // Check optional protected attributes list (usually only the 5 skipped ones,
    // but check if a subclass defines extra serializable protected attributes).
    let mut protected_extra: Vec<String> = Vec::new();
    if let Ok(prot) = event_data.getattr("_SERIALIZABLE_PROTECTED_ATTRIBUTES") {
        if let Ok(seq) = prot.downcast::<PySequence>() {
            if let Ok(len) = seq.len() {
                for i in 0..len {
                    if let Ok(item) = seq.get_item(i) {
                        if let Ok(s) = item.extract::<String>() {
                            if !is_skipped_attr(&s) {
                                protected_extra.push(s);
                            }
                        }
                    }
                }
            }
        }
    }

    let mut items: Vec<(String, Bound<'_, PyAny>)> = Vec::with_capacity(dict.len());
    for (k_obj, v_obj) in dict.iter() {
        if v_obj.is_none() {
            continue;
        }
        let k_str = k_obj.downcast::<PyString>()?.to_str()?;
        if is_skipped_attr(k_str) {
            continue;
        }
        if k_str.starts_with('_') && !protected_extra.iter().any(|p| p == k_str) {
            continue;
        }
        items.push((k_str.to_owned(), v_obj));
    }

    items.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = Md5::new();
    hasher.update(b"data_type: ");
    hasher.update(data_type.as_bytes());

    let mut scratch = String::with_capacity(128);

    for (attr_name, val) in &items {
        // Fast-path exact Python types in order of frequency.
        if val.is_exact_instance_of::<PyString>() {
            let s = val.downcast::<PyString>()?.to_str()?;
            hasher.update(b", ");
            hasher.update(attr_name.as_bytes());
            hasher.update(b": ");
            hasher.update(s.as_bytes());
            continue;
        }
        if val.is_exact_instance_of::<PyBool>() {
            let b: bool = val.extract()?;
            hasher.update(b", ");
            hasher.update(attr_name.as_bytes());
            hasher.update(if b { b": True".as_slice() } else { b": False".as_slice() });
            continue;
        }
        if val.is_exact_instance_of::<PyInt>() {
            hasher.update(b", ");
            hasher.update(attr_name.as_bytes());
            hasher.update(b": ");
            if let Ok(i) = val.extract::<i64>() {
                use std::fmt::Write;
                scratch.clear();
                let _ = write!(&mut scratch, "{}", i);
                hasher.update(scratch.as_bytes());
            } else {
                let s_obj = val.str()?;
                hasher.update(s_obj.to_str()?.as_bytes());
            }
            continue;
        }
        if val.is_exact_instance_of::<PyFloat>() {
            let s_obj = val.str()?;
            hasher.update(b", ");
            hasher.update(attr_name.as_bytes());
            hasher.update(b": ");
            hasher.update(s_obj.to_str()?.as_bytes());
            continue;
        }
        if val.is_instance(dt_base_class)? {
            continue;
        }
        if val.is_instance_of::<PyList>() {
            let list = val.downcast::<PyList>()?;
            if !list.is_empty() {
                let first = list.get_item(0)?;
                if first.is_instance(dt_base_class)? {
                    continue;
                }
            }
            let s_obj = val.str()?;
            hasher.update(b", ");
            hasher.update(attr_name.as_bytes());
            hasher.update(b": ");
            hasher.update(s_obj.to_str()?.as_bytes());
            continue;
        }
        // Check subclasses of (bool, float, int, list, str)
        if val.is_instance_of::<PyBool>()
            || val.is_instance_of::<PyFloat>()
            || val.is_instance_of::<PyInt>()
            || val.is_instance_of::<PyString>()
        {
            let s_obj = val.str()?;
            hasher.update(b", ");
            hasher.update(attr_name.as_bytes());
            hasher.update(b": ");
            hasher.update(s_obj.to_str()?.as_bytes());
            continue;
        }

        let type_repr = val.get_type().repr()?;
        return Err(PyRuntimeError::new_err(format!(
            "Unsupported attribute: {} value type: {}",
            attr_name,
            type_repr.to_str()?
        )));
    }

    if let Some(stream_attrs) = stream_attributes {
        for item in stream_attrs.iter() {
            let s = item.downcast::<PyString>()?.to_str()?;
            hasher.update(b", ");
            hasher.update(s.as_bytes());
        }
    }

    let _ = py;
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{:02x}", b);
    }
    Ok(hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash_attribute_strings_matches_python_md5() {
        let attrs = ["data_type: fs:stat", "filename: /etc/passwd", "inode: 42"];
        // Python: hashlib.md5(b"data_type: fs:stat, filename: /etc/passwd, inode: 42").hexdigest()
        let h = hash_attribute_strings(&attrs);
        assert_eq!(h.len(), 32);
        assert_eq!(h, "f021f7df93e4ba5c2b4be3c2abc2377f");
    }
}
