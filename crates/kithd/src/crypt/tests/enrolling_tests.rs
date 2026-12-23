//! The lock of the tests that take or read the process-wide [`Enrolling`] flag, which tests
//! run in parallel would otherwise find held by one another.

pub static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
