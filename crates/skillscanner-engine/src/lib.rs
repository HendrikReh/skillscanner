//! Finds and analyses AI agent skills and plugins. Nothing that is scanned is ever run, imported
//! or installed, and no network connection is made.

mod agents;
mod analyse;
mod components;
mod engine;
mod finding;
mod mask;
mod parse;
mod scan;
mod tree;

pub use agents::Locations;
pub use engine::LocalEngine;
