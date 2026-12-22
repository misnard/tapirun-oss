//! One connection per controller or worker journal. No second handle is opened
//! by Python during writes. Preserve SQLite's WAL format and public error codes.
use pyo3::IntoPyObjectExt;
mod access;
mod activity;
mod broker;
mod http;
mod inventory;
mod meter;
mod receipt;
mod replays;

use pyo3::exceptions::{PyIndexError, PyRuntimeError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyFloat, PyInt, PyString, PyTuple};
use rusqlite::{Connection, Error, ErrorCode, TransactionBehavior, params_from_iter, types::Value};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::{self, ThreadId};
use std::time::Duration;

pyo3::import_exception!(ios_replay.common, ReplayError);
pyo3::import_exception!(sqlite3, OperationalError);
pyo3::import_exception!(sqlite3, ProgrammingError);
pyo3::import_exception!(sqlite3, IntegrityError);
pyo3::import_exception!(sqlite3, DatabaseError);

fn db_error(py: Python<'_>, error: Error) -> PyErr {
    let code = error.sqlite_error();
    let msg = error.to_string();
    let err = match code.map(|e| e.code) {
        Some(ErrorCode::ConstraintViolation) => IntegrityError::new_err(msg),
        Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => DatabaseError::new_err(msg),
        _ if matches!(
            error,
            Error::InvalidParameterCount(_, _) | Error::MultipleStatement
        ) =>
        {
            ProgrammingError::new_err(msg)
        }
        _ => OperationalError::new_err(msg),
    };
    if let Some(code) = code
        && let Err(e) = err
            .value(py)
            .setattr("sqlite_errorcode", code.extended_code)
    {
        return e;
    }
    err
}

fn parameter(item: Bound<'_, PyAny>) -> PyResult<Value> {
    Ok(if item.is_none() {
        Value::Null
    } else if let Ok(bytes) = item.cast::<PyBytes>() {
        Value::Blob(bytes.as_bytes().to_vec())
    } else if item.is_instance_of::<PyString>() {
        Value::Text(item.extract()?)
    } else if item.is_instance_of::<PyInt>() {
        Value::Integer(item.extract()?)
    } else if item.is_instance_of::<PyFloat>() {
        Value::Real(item.extract()?)
    } else {
        return Err(ProgrammingError::new_err("Unsupported SQL parameter"));
    })
}

// Named access and iteration must agree, including for duplicate column names
// in joins. A dict would discard values used by the recovery signatures.
#[pyclass(module = "_tapirun_native", frozen)]
struct Row {
    columns: Arc<Vec<String>>,
    values: Py<PyTuple>,
}

#[pymethods]
impl Row {
    fn keys(&self) -> Vec<String> {
        self.columns.as_ref().clone()
    }
    fn __len__(&self) -> usize {
        self.columns.len()
    }
    fn __iter__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        self.values.bind(py).call_method0("__iter__")
    }
    fn __getitem__<'py>(&self, key: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
        let values = self.values.bind(key.py());
        if let Ok(name) = key.cast::<PyString>() {
            let name = name.to_cow()?;
            let i = self
                .columns
                .iter()
                .position(|k| k.eq_ignore_ascii_case(&name))
                .ok_or_else(|| PyIndexError::new_err("No item with that key"))?;
            values.get_item(i)
        } else {
            values.as_any().get_item(key)
        }
    }
}

#[pyclass(module = "_tapirun_native")]
struct Cursor {
    #[pyo3(get)]
    rowcount: i64,
    rows: VecDeque<Row>,
}

#[pymethods]
impl Cursor {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __next__(&mut self) -> Option<Row> {
        self.fetchone()
    }
    fn fetchone(&mut self) -> Option<Row> {
        self.rows.pop_front()
    }
    fn fetchall(&mut self) -> Vec<Row> {
        self.rows.drain(..).collect()
    }
}

#[pyclass(module = "_tapirun_native", frozen)]
struct Database {
    owner: ThreadId,
    db: Mutex<Option<Connection>>,
}

impl Database {
    fn with<T>(&self, op: impl FnOnce(&Connection) -> PyResult<T>) -> PyResult<T> {
        if self.owner != thread::current().id() {
            return Err(ProgrammingError::new_err(
                "SQLite connection belongs to another thread",
            ));
        }
        let guard = self
            .db
            .try_lock()
            .map_err(|_| PyRuntimeError::new_err("Database in use"))?;
        let db = guard
            .as_ref()
            .ok_or_else(|| ProgrammingError::new_err("Closed database"))?;
        op(db)
    }

    fn query(
        &self,
        py: Python<'_>,
        sql: &str,
        params: Vec<Value>,
        first: bool,
    ) -> PyResult<Cursor> {
        self.with(|db| {
            let fail = |e| db_error(py, e);
            let mut stmt = db.prepare_cached(sql).map_err(fail)?;
            let mut result = Cursor {
                rowcount: -1,
                rows: VecDeque::new(),
            };
            let args = params_from_iter(params.iter());
            if stmt.column_count() == 0 {
                let changed = stmt.execute(args).map_err(fail)?;
                if sql.split_ascii_whitespace().next().is_some_and(|verb| {
                    ["INSERT", "DELETE", "UPDATE", "REPLACE"]
                        .iter()
                        .any(|s| verb.eq_ignore_ascii_case(s))
                }) {
                    result.rowcount = changed as i64;
                }
                return Ok(result);
            }
            let columns = Arc::new(stmt.column_names().map(str::to_owned).collect::<Vec<_>>());
            let mut rows = stmt.query(args).map_err(fail)?;
            while let Some(row) = rows.next().map_err(fail)? {
                let mut values = Vec::with_capacity(columns.len());
                for i in 0..columns.len() {
                    use rusqlite::types::ValueRef;
                    let value = match row.get_ref(i).map_err(fail)? {
                        ValueRef::Null => py.None(),
                        ValueRef::Integer(n) => n.into_py_any(py)?,
                        ValueRef::Real(n) => n.into_py_any(py)?,
                        ValueRef::Text(s) => std::str::from_utf8(s)
                            .map_err(|_| OperationalError::new_err("Invalid UTF-8 in SQLite TEXT"))?
                            .into_py_any(py)?,
                        ValueRef::Blob(b) => PyBytes::new(py, b).into_any().unbind(),
                    };
                    values.push(value);
                }
                result.rows.push_back(Row {
                    columns: Arc::clone(&columns),
                    values: PyTuple::new(py, values)?.unbind(),
                });
                if first {
                    break;
                }
            }
            Ok(result)
        })
    }
}

#[pymethods]
impl Database {
    #[new]
    fn new(py: Python<'_>, path: PathBuf, migrations: Vec<String>) -> PyResult<Self> {
        let fail = |e| db_error(py, e);
        let mut db = Connection::open(path).map_err(fail)?;
        db.busy_timeout(Duration::from_secs(5)).map_err(fail)?;
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;").map_err(fail)?;
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(fail)?;
        if version < 0 || version as usize > migrations.len() {
            return Err(ReplayError::new_err((
                "schema_too_new",
                "Update Tapirun before opening this database.",
            )));
        }
        for (i, sql) in migrations.iter().enumerate().skip(version as usize) {
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(fail)?;
            tx.execute_batch(sql).map_err(fail)?;
            tx.pragma_update(None, "user_version", (i + 1) as i64)
                .map_err(fail)?;
            tx.commit().map_err(fail)?;
        }
        db.set_prepared_statement_cache_capacity(128);
        Ok(Self {
            owner: thread::current().id(),
            db: Mutex::new(Some(db)),
        })
    }

    #[pyo3(signature=(sql, params=None))]
    fn execute(
        &self,
        py: Python<'_>,
        sql: &str,
        params: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Cursor> {
        let args = match params {
            Some(p) => p
                .try_iter()?
                .map(|value| parameter(value?))
                .collect::<PyResult<Vec<_>>>()?,
            None => Vec::new(),
        };
        self.query(py, sql, args, false)
    }
    fn one(&self, py: Python<'_>, sql: &str, params: &Bound<'_, PyTuple>) -> PyResult<Option<Row>> {
        let args = params.iter().map(parameter).collect::<PyResult<Vec<_>>>()?;
        Ok(self.query(py, sql, args, true)?.fetchone())
    }
    fn close(&self) -> PyResult<()> {
        self.db
            .try_lock()
            .map_err(|_| PyRuntimeError::new_err("Database in use"))?
            .take();
        Ok(())
    }
    #[getter]
    fn total_changes(&self) -> PyResult<u64> {
        self.with(|db| Ok(db.total_changes()))
    }
    #[getter]
    fn in_transaction(&self) -> PyResult<bool> {
        self.with(|db| Ok(!db.is_autocommit()))
    }
    fn commit(&self, py: Python<'_>) -> PyResult<()> {
        self.with(|db| {
            if db.is_autocommit() {
                Ok(())
            } else {
                db.execute_batch("COMMIT").map_err(|e| db_error(py, e))
            }
        })
    }
    fn rollback(&self, py: Python<'_>) -> PyResult<()> {
        self.with(|db| {
            if db.is_autocommit() {
                Ok(())
            } else {
                db.execute_batch("ROLLBACK").map_err(|e| db_error(py, e))
            }
        })
    }
    fn backup_to(&self, py: Python<'_>, path: PathBuf) -> PyResult<()> {
        self.with(|db| {
            db.backup(rusqlite::MAIN_DB, path, rusqlite::backup::NO_PROGRESS)
                .map_err(|e| db_error(py, e))
        })
    }
}

pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    broker::register(module)?;
    inventory::register(module)?;
    meter::register(module)?;
    module.add_function(wrap_pyfunction!(receipt::complete_job, module)?)?;
    replays::register(module)?;
    access::register(module)?;
    activity::register(module)?;
    module.add_function(wrap_pyfunction!(http::control_read, module)?)?;
    module.add_class::<Database>()
}
