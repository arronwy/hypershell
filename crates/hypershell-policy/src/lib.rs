//! Platform-neutral parsing, validation, and hashing of policy declarations.

pub mod builtin;
mod digest;
pub mod syscalls;
pub mod v1;

pub use digest::{canonical_json, document_hash};
pub use hypershell_exec_rules as exec_rules;
pub use v1::{PolicyDocumentV1, SchemaErrors, SchemaIssue};
