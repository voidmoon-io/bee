//! Nested fixture source for directory-walking `find_symbol` tests.

pub struct WorkerPool {
    pub size: usize,
}

impl WorkerPool {
    pub fn new(size: usize) -> Self {
        Self { size }
    }
}

pub fn normalize_host(raw: &str) -> String {
    raw.to_ascii_lowercase()
}
