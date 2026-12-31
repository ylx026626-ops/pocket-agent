//! Shared contracts for the portable, blocking PocketAgent harness.
//!
//! Frozen in Phase 1C. Each slice replaces only its own module roots.

pub mod platform;
pub mod types;

// S1
pub mod config;
pub mod session;
pub mod vault;
// S2
pub mod llm;
// S3
pub mod mcp;
pub mod tools;
// S4
pub mod agent;
pub mod cli;
