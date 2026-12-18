//! Kleine, von mehreren Modulen genutzte Hilfsfunktionen.

use std::time::{SystemTime, UNIX_EPOCH};

/// Sekunden seit dem Unix-Epoch (0, falls die Systemuhr davor steht).
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Millisekunden seit dem Unix-Epoch (0, falls die Systemuhr davor steht).
pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Sekunden seit dem Unix-Epoch als `i64` (für SQL und Zertifikatsrechnung).
pub fn now_secs_i64() -> i64 {
    now_secs() as i64
}
