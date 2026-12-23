//! Named places to die at, for the test that kills the program at each step.

/// Stops the program dead if `STRUT_RUN_CRASH_AT` names this place. Not in a
/// release build.
pub fn point(name: &str) {
    if cfg!(debug_assertions) && std::env::var_os("STRUT_RUN_CRASH_AT").is_some_and(|v| v == name) {
        std::process::abort();
    }
}
