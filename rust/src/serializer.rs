//! Fast PyO3 serializer/deserializer for Plaso AttributeContainers (exact JSON parity)
//! plus reusable thread-local zlib-rs compression/decompression (eliminating ~256KB
//! deflate-state allocation per container).

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{
    PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PySequence, PyString, PyTuple,
};
use serde_json::{Map, Number, Value};
use std::cell::RefCell;

/// Default zlib compression level (level 3 with zlib-rs gives ~4-6x speedup over
/// CPython's level 6 with nearly identical compressed file size and 100% RFC 1950 parity).
pub const DEFAULT_ZLIB_LEVEL: u32 = 3;

const FAST_DATETIME_TIMESTAMP_CLASSES: &[&str] = &[
    "Filetime",
    "PosixTime",
    "PosixTimeInMilliseconds",
    "PosixTimeInMicroseconds",
    "PosixTimeInNanoseconds",
    "WebKitTime",
    "CocoaTime",
    "JavaTime",
];

thread_local! {
    static ZLIB_COMPRESSOR: RefCell<(u32, Compress)> = RefCell::new((
        DEFAULT_ZLIB_LEVEL,
        Compress::new(Compression::new(DEFAULT_ZLIB_LEVEL), true),
    ));
    static ZLIB_DECOMPRESSOR: RefCell<Decompress> = RefCell::new(Decompress::new(true));
}

/// Compress bytes with standard RFC 1950 zlib stream using a reusable thread-local
/// `flate2::Compress` state (zero 256 KB deflate-state allocations per call).
pub fn compress_zlib_bytes(data: &[u8], level: u32) -> std::io::Result<Vec<u8>> {
    ZLIB_COMPRESSOR.with(|cell| {
        let mut guard = cell.borrow_mut();
        if guard.0 != level {
            guard.0 = level;
            guard.1 = Compress::new(Compression::new(level), true);
        } else {
            guard.1.reset();
        }
        let comp = &mut guard.1;

        let mut out = Vec::with_capacity(data.len().min(4096) / 2 + 64);
        let mut total_in = 0usize;
        let mut buf = [0u8; 8192];

        loop {
            let before_in = comp.total_in() as usize;
            let before_out = comp.total_out() as usize;
            let status = comp
                .compress(&data[total_in..], &mut buf, FlushCompress::Finish)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
            total_in += (comp.total_in() as usize) - before_in;
            let produced = (comp.total_out() as usize) - before_out;
            out.extend_from_slice(&buf[..produced]);
            match status {
                Status::StreamEnd => break,
                Status::Ok | Status::BufError => {
                    if produced == 0 && total_in >= data.len() {
                        break;
                    }
                }
            }
        }
        Ok(out)
    })
}

/// Decompress standard RFC 1950 zlib stream using a reusable thread-local `flate2::Decompress`.
pub fn decompress_zlib_bytes(data: &[u8]) -> std::io::Result<Vec<u8>> {
    ZLIB_DECOMPRESSOR.with(|cell| {
        let mut decomp = cell.borrow_mut();
        decomp.reset(true);

        let mut out = Vec::with_capacity(data.len() * 2 + 64);
        let mut total_in = 0usize;
        let mut buf = [0u8; 8192];

        loop {
            let before_in = decomp.total_in() as usize;
            let before_out = decomp.total_out() as usize;
            let status = decomp
                .decompress(&data[total_in..], &mut buf, FlushDecompress::Finish)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
            total_in += (decomp.total_in() as usize) - before_in;
            let produced = (decomp.total_out() as usize) - before_out;
            out.extend_from_slice(&buf[..produced]);
            match status {
                Status::StreamEnd => break,
                Status::Ok => continue,
                Status::BufError => {
                    if produced == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "Incomplete zlib stream",
                        ));
                    }
                }
            }
        }
        Ok(out)
    })
}

#[pyfunction]
#[pyo3(signature = (data, level=DEFAULT_ZLIB_LEVEL))]
pub fn compress_zlib<'py>(
    py: Python<'py>,
    data: &[u8],
    level: u32,
) -> PyResult<Bound<'py, PyBytes>> {
    let compressed = compress_zlib_bytes(data, level)
        .map_err(|e| PyOSError::new_err(format!("zlib compress failed: {}", e)))?;
    Ok(PyBytes::new(py, &compressed))
}

#[pyfunction]
pub fn decompress_zlib<'py>(py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let decompressed = decompress_zlib_bytes(data)
        .map_err(|e| PyOSError::new_err(format!("zlib decompress failed: {}", e)))?;
    Ok(PyBytes::new(py, &decompressed))
}

pub struct PyTypeRefs<'py> {
    pub dt_base_cls: &'py Bound<'py, PyAny>,
    pub ident_cls: &'py Bound<'py, PyAny>,
    pub fallback_to_json: &'py Bound<'py, PyAny>,
}

fn serialize_datetime_fast(
    val: &Bound<'_, PyAny>,
    fallback_to_json: &Bound<'_, PyAny>,
) -> PyResult<Value> {
    let type_obj = val.get_type();
    let class_name_obj = type_obj.name()?;
    let class_name = class_name_obj.to_str()?;

    if class_name == "NotSet" || class_name == "Never" || class_name == "InvalidTime" {
        let mut map = Map::new();
        map.insert(
            "__class_name__".to_owned(),
            Value::String(class_name.to_owned()),
        );
        map.insert(
            "__type__".to_owned(),
            Value::String("DateTimeValues".to_owned()),
        );
        if let Ok(dict_obj) = val.getattr("__dict__") {
            if let Ok(d) = dict_obj.downcast::<PyDict>() {
                if let Ok(Some(v)) = d.get_item("is_local_time") {
                    if v.is_truthy().unwrap_or(false) {
                        map.insert("is_local_time".to_owned(), Value::Bool(true));
                    }
                }
                if let Ok(Some(v)) = d.get_item("_time_zone_offset") {
                    if !v.is_none() && v.is_truthy().unwrap_or(false) {
                        if let Ok(off) = v.extract::<i64>() {
                            map.insert("time_zone_offset".to_owned(), Value::Number(off.into()));
                        }
                    }
                }
                if let Ok(Some(v)) = d.get_item("time_zone_hint") {
                    if let Ok(s) = v.extract::<String>() {
                        if !s.is_empty() {
                            map.insert("time_zone_hint".to_owned(), Value::String(s));
                        }
                    }
                }
                if let Ok(Some(v)) = d.get_item("_string") {
                    if let Ok(s) = v.extract::<String>() {
                        map.insert("string".to_owned(), Value::String(s));
                    }
                }
            }
        }
        return Ok(Value::Object(map));
    }

    if FAST_DATETIME_TIMESTAMP_CLASSES.contains(&class_name) {
        if let Ok(dict_obj) = val.getattr("__dict__") {
            if let Ok(d) = dict_obj.downcast::<PyDict>() {
                let mut map = Map::new();
                map.insert(
                    "__class_name__".to_owned(),
                    Value::String(class_name.to_owned()),
                );
                map.insert(
                    "__type__".to_owned(),
                    Value::String("DateTimeValues".to_owned()),
                );

                if let Ok(Some(v)) = d.get_item("is_local_time") {
                    if v.is_truthy().unwrap_or(false) {
                        map.insert("is_local_time".to_owned(), Value::Bool(true));
                    }
                }
                if let Ok(Some(v)) = d.get_item("_time_zone_offset") {
                    if !v.is_none() && v.is_truthy().unwrap_or(false) {
                        if let Ok(off) = v.extract::<i64>() {
                            map.insert("time_zone_offset".to_owned(), Value::Number(off.into()));
                        } else {
                            let py_dict = val.call_method0("CopyToSerializableDict")?;
                            return py_json_obj_to_serde(&py_dict);
                        }
                    }
                }
                if let Ok(Some(v)) = d.get_item("time_zone_hint") {
                    if let Ok(s) = v.extract::<String>() {
                        if !s.is_empty() {
                            map.insert("time_zone_hint".to_owned(), Value::String(s));
                        }
                    }
                }

                if let Ok(Some(ts_obj)) = d.get_item("_timestamp") {
                    if ts_obj.is_none() {
                        map.insert("timestamp".to_owned(), Value::Null);
                    } else if let Ok(i) = ts_obj.extract::<i64>() {
                        map.insert("timestamp".to_owned(), Value::Number(i.into()));
                    } else if let Ok(u) = ts_obj.extract::<u64>() {
                        map.insert("timestamp".to_owned(), Value::Number(u.into()));
                    } else if let Ok(f) = ts_obj.extract::<f64>() {
                        if let Some(n) = Number::from_f64(f) {
                            map.insert("timestamp".to_owned(), Value::Number(n));
                        } else {
                            let py_dict = fallback_to_json.call1((val,))?;
                            return py_json_obj_to_serde(&py_dict);
                        }
                    } else {
                        let py_dict = val.call_method0("CopyToSerializableDict")?;
                        return py_json_obj_to_serde(&py_dict);
                    }
                    return Ok(Value::Object(map));
                }
            }
        }
    }

    let py_dict = val.call_method0("CopyToSerializableDict")?;
    py_json_obj_to_serde(&py_dict)
}

fn py_json_obj_to_serde(val: &Bound<'_, PyAny>) -> PyResult<Value> {
    if val.is_none() {
        return Ok(Value::Null);
    }
    if val.is_exact_instance_of::<PyString>() {
        return Ok(Value::String(val.downcast::<PyString>()?.to_str()?.to_owned()));
    }
    if val.is_exact_instance_of::<PyBool>() {
        return Ok(Value::Bool(val.extract::<bool>()?));
    }
    if val.is_exact_instance_of::<PyInt>() {
        if let Ok(i) = val.extract::<i64>() {
            return Ok(Value::Number(i.into()));
        }
        if let Ok(u) = val.extract::<u64>() {
            return Ok(Value::Number(u.into()));
        }
        return Err(PyValueError::new_err("Integer out of i64/u64 JSON fast-path range"));
    }
    if val.is_exact_instance_of::<PyFloat>() {
        let f = val.extract::<f64>()?;
        return match Number::from_f64(f) {
            Some(n) => Ok(Value::Number(n)),
            None => Err(PyValueError::new_err("Non-finite float")),
        };
    }
    if let Ok(list) = val.downcast::<PyList>() {
        let mut out = Vec::with_capacity(list.len());
        for item in list.iter() {
            out.push(py_json_obj_to_serde(&item)?);
        }
        return Ok(Value::Array(out));
    }
    if let Ok(tuple) = val.downcast::<PyTuple>() {
        let mut out = Vec::with_capacity(tuple.len());
        for item in tuple.iter() {
            out.push(py_json_obj_to_serde(&item)?);
        }
        return Ok(Value::Array(out));
    }
    if let Ok(dict) = val.downcast::<PyDict>() {
        let mut map = Map::new();
        for (k, v) in dict.iter() {
            let ks = k.downcast::<PyString>()?.to_str()?.to_owned();
            map.insert(ks, py_json_obj_to_serde(&v)?);
        }
        return Ok(Value::Object(map));
    }
    if val.is_instance_of::<PyBool>() {
        return Ok(Value::Bool(val.extract::<bool>()?));
    }
    if val.is_instance_of::<PyInt>() {
        if let Ok(i) = val.extract::<i64>() {
            return Ok(Value::Number(i.into()));
        }
        if let Ok(u) = val.extract::<u64>() {
            return Ok(Value::Number(u.into()));
        }
    }
    if val.is_instance_of::<PyString>() {
        return Ok(Value::String(val.extract::<String>()?));
    }
    if val.is_instance_of::<PyFloat>() {
        let f = val.extract::<f64>()?;
        if let Some(n) = Number::from_f64(f) {
            return Ok(Value::Number(n));
        }
    }
    Err(PyValueError::new_err(format!(
        "Unsupported JSON object type: {}",
        val.get_type().name()?
    )))
}

fn convert_value_to_json(val: &Bound<'_, PyAny>, refs: &PyTypeRefs<'_>) -> PyResult<Value> {
    if val.is_none() {
        return Ok(Value::Null);
    }
    if val.is_exact_instance_of::<PyString>() {
        return Ok(Value::String(val.downcast::<PyString>()?.to_str()?.to_owned()));
    }
    if val.is_exact_instance_of::<PyBool>() {
        return Ok(Value::Bool(val.extract::<bool>()?));
    }
    if val.is_exact_instance_of::<PyInt>() {
        if let Ok(i) = val.extract::<i64>() {
            return Ok(Value::Number(i.into()));
        }
        if let Ok(u) = val.extract::<u64>() {
            return Ok(Value::Number(u.into()));
        }
        return Err(PyValueError::new_err("BigInt fallback"));
    }
    if val.is_exact_instance_of::<PyFloat>() {
        let f = val.extract::<f64>()?;
        return match Number::from_f64(f) {
            Some(n) => Ok(Value::Number(n)),
            None => Err(PyValueError::new_err("Non-finite float fallback")),
        };
    }
    if val.is_exact_instance_of::<PyList>() {
        let list = val.downcast::<PyList>()?;
        let mut out = Vec::with_capacity(list.len());
        for item in list.iter() {
            out.push(convert_value_to_json(&item, refs)?);
        }
        return Ok(Value::Array(out));
    }
    if val.is_exact_instance_of::<PyTuple>() {
        let tuple = val.downcast::<PyTuple>()?;
        let mut vals = Vec::with_capacity(tuple.len());
        for item in tuple.iter() {
            vals.push(convert_value_to_json(&item, refs)?);
        }
        let mut map = Map::new();
        map.insert("__type__".to_owned(), Value::String("tuple".to_owned()));
        map.insert("values".to_owned(), Value::Array(vals));
        return Ok(Value::Object(map));
    }
    if val.is_instance(refs.dt_base_cls)? {
        return serialize_datetime_fast(val, refs.fallback_to_json);
    }
    if val.is_instance(refs.ident_cls)? {
        let name_obj = val.getattr("name")?;
        let seq_obj = val.getattr("sequence_number")?;
        if !name_obj.is_none() && !seq_obj.is_none() {
            let name: String = name_obj.extract()?;
            let seq: i64 = seq_obj.extract()?;
            return Ok(Value::String(format!("{}.{}", name, seq)));
        }
        return Ok(Value::Null);
    }
    let converted = refs.fallback_to_json.call1((val,))?;
    py_json_obj_to_serde(&converted)
}

/// Internal helper that serializes a container into `(bytes, raw_len)`.
pub fn serialize_container_vec(
    container: &Bound<'_, PyAny>,
    dt_base_cls: &Bound<'_, PyAny>,
    ident_cls: &Bound<'_, PyAny>,
    fallback_to_json: &Bound<'_, PyAny>,
    compress: bool,
    zlib_level: u32,
) -> PyResult<(Vec<u8>, usize)> {
    let container_type: String = container.getattr("CONTAINER_TYPE")?.extract()?;

    let mut protected: Vec<String> = Vec::new();
    if let Ok(prot) = container.getattr("_SERIALIZABLE_PROTECTED_ATTRIBUTES") {
        if let Ok(seq) = prot.downcast::<PySequence>() {
            if let Ok(len) = seq.len() {
                for i in 0..len {
                    if let Ok(item) = seq.get_item(i) {
                        if let Ok(s) = item.extract::<String>() {
                            protected.push(s);
                        }
                    }
                }
            }
        }
    }

    let refs = PyTypeRefs {
        dt_base_cls,
        ident_cls,
        fallback_to_json,
    };

    let dict_obj = container.getattr("__dict__")?;
    let dict = dict_obj.downcast::<PyDict>()?;

    let mut map = Map::new();
    map.insert(
        "__type__".to_owned(),
        Value::String("AttributeContainer".to_owned()),
    );
    map.insert(
        "__container_type__".to_owned(),
        Value::String(container_type.clone()),
    );

    for (k_obj, v_obj) in dict.iter() {
        if v_obj.is_none() {
            continue;
        }
        let k_str = k_obj.downcast::<PyString>()?.to_str()?;
        if k_str.starts_with('_') && !protected.iter().any(|p| p == k_str) {
            continue;
        }
        let jv = convert_value_to_json(&v_obj, &refs)?;
        map.insert(k_str.to_owned(), jv);
    }

    if container_type == "event_data" && !map.contains_key("_event_data_stream_identifier") {
        if let Ok(eds_id) = container.call_method0("GetEventDataStreamIdentifier") {
            if !eds_id.is_none() {
                let s: String = eds_id.call_method0("CopyToString")?.extract()?;
                map.insert(
                    "_event_data_stream_identifier".to_owned(),
                    Value::String(s),
                );
            }
        }
    }

    let raw = serde_json::to_vec(&Value::Object(map))
        .map_err(|e| PyOSError::new_err(format!("JSON encode error: {}", e)))?;
    let raw_len = raw.len();
    if compress {
        let compressed = compress_zlib_bytes(&raw, zlib_level)
            .map_err(|e| PyOSError::new_err(format!("zlib compress error: {}", e)))?;
        Ok((compressed, raw_len))
    } else {
        Ok((raw, raw_len))
    }
}

#[pyfunction]
#[pyo3(signature = (container, dt_base_cls, ident_cls, fallback_to_json, compress=true, zlib_level=DEFAULT_ZLIB_LEVEL))]
pub fn serialize_container<'py>(
    py: Python<'py>,
    container: &Bound<'py, PyAny>,
    dt_base_cls: &Bound<'py, PyAny>,
    ident_cls: &Bound<'py, PyAny>,
    fallback_to_json: &Bound<'py, PyAny>,
    compress: bool,
    zlib_level: u32,
) -> PyResult<(Bound<'py, PyBytes>, usize)> {
    let (out_bytes, raw_len) = serialize_container_vec(
        container,
        dt_base_cls,
        ident_cls,
        fallback_to_json,
        compress,
        zlib_level,
    )?;
    Ok((PyBytes::new(py, &out_bytes), raw_len))
}

fn serde_value_to_py<'py>(
    py: Python<'py>,
    val: &Value,
    convert_json_dict_fn: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    match val {
        Value::Null => Ok(py.None().into_bound(py)),
        Value::Bool(b) => Ok(PyBool::new(py, *b).to_owned().into_any()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.into_pyobject(py)?.into_any())
            } else if let Some(u) = n.as_u64() {
                Ok(u.into_pyobject(py)?.into_any())
            } else if let Some(f) = n.as_f64() {
                Ok(f.into_pyobject(py)?.into_any())
            } else {
                Err(PyValueError::new_err("Unsupported JSON number"))
            }
        }
        Value::String(s) => Ok(PyString::new(py, s).into_any()),
        Value::Array(arr) => {
            let mut items = Vec::with_capacity(arr.len());
            for elem in arr {
                items.push(serde_value_to_py(py, elem, convert_json_dict_fn)?);
            }
            Ok(PyList::new(py, items)?.into_any())
        }
        Value::Object(map) => {
            let py_dict = PyDict::new(py);
            for (k, v) in map {
                py_dict.set_item(k, serde_value_to_py_raw(py, v)?)?;
            }
            convert_json_dict_fn.call1((py_dict,))
        }
    }
}

fn serde_value_to_py_raw<'py>(py: Python<'py>, val: &Value) -> PyResult<Bound<'py, PyAny>> {
    match val {
        Value::Null => Ok(py.None().into_bound(py)),
        Value::Bool(b) => Ok(PyBool::new(py, *b).to_owned().into_any()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.into_pyobject(py)?.into_any())
            } else if let Some(u) = n.as_u64() {
                Ok(u.into_pyobject(py)?.into_any())
            } else if let Some(f) = n.as_f64() {
                Ok(f.into_pyobject(py)?.into_any())
            } else {
                Err(PyValueError::new_err("Unsupported JSON number"))
            }
        }
        Value::String(s) => Ok(PyString::new(py, s).into_any()),
        Value::Array(arr) => {
            let mut items = Vec::with_capacity(arr.len());
            for elem in arr {
                items.push(serde_value_to_py_raw(py, elem)?);
            }
            Ok(PyList::new(py, items)?.into_any())
        }
        Value::Object(map) => {
            let py_dict = PyDict::new(py);
            for (k, v) in map {
                py_dict.set_item(k, serde_value_to_py_raw(py, v)?)?;
            }
            Ok(py_dict.into_any())
        }
    }
}

#[pyfunction]
#[pyo3(signature = (blob, is_zlib, create_container_fn, convert_json_dict_fn, ident_cls))]
pub fn deserialize_event_data<'py>(
    py: Python<'py>,
    blob: &[u8],
    is_zlib: bool,
    create_container_fn: &Bound<'py, PyAny>,
    convert_json_dict_fn: &Bound<'py, PyAny>,
    ident_cls: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let parsed: Value = if is_zlib {
        let raw = decompress_zlib_bytes(blob)
            .map_err(|e| PyOSError::new_err(format!("zlib decompress error: {}", e)))?;
        serde_json::from_slice(&raw)
            .map_err(|e| PyOSError::new_err(format!("JSON parse error: {}", e)))?
    } else {
        serde_json::from_slice(blob)
            .map_err(|e| PyOSError::new_err(format!("JSON parse error: {}", e)))?
    };

    let map = parsed
        .as_object()
        .ok_or_else(|| PyValueError::new_err("Expected JSON object"))?;

    let container_type = map
        .get("__container_type__")
        .and_then(Value::as_str)
        .ok_or_else(|| PyValueError::new_err("Missing __container_type__"))?;

    let container = create_container_fn.call1((container_type,))?;
    let dict_obj = container.getattr("__dict__")?;
    let py_dict = dict_obj.downcast::<PyDict>()?;

    for (k, v) in map {
        let py_val = serde_value_to_py(py, v, convert_json_dict_fn)?;
        if py_val.is_instance_of::<PyBytes>() {
            return Err(PyValueError::new_err(format!(
                "Event data attribute value: {} of type bytes is not supported.",
                k
            )));
        }
        if py_val.is_instance_of::<PyDict>() {
            return Err(PyValueError::new_err(format!(
                "Event data attribute value: {} of type dict is not supported.",
                k
            )));
        }
        py_dict.set_item(k, py_val)?;
    }

    if container_type == "event_data" {
        if let Some(Value::String(s)) = map.get("_event_data_stream_identifier") {
            if !s.is_empty() {
                let ident = ident_cls.call0()?;
                ident.call_method1("CopyFromString", (s.as_str(),))?;
                container.call_method1("SetEventDataStreamIdentifier", (ident,))?;
            }
        }
    }

    Ok(container)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zlib_roundtrip() {
        let payload = br#"{"__type__":"AttributeContainer","__container_type__":"event_data","data_type":"fs:stat"}"#;
        for _ in 0..10 {
            let compressed = compress_zlib_bytes(payload, DEFAULT_ZLIB_LEVEL).unwrap();
            let restored = decompress_zlib_bytes(&compressed).unwrap();
            assert_eq!(restored, payload);
        }
    }
}
