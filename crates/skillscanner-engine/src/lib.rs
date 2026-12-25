//! Finds and analyses AI agent skills and plugins. Nothing that is scanned is ever run, imported
//! or installed. Only a scan of a git repository or a comparison uses the network.

mod actions;
mod agents;
mod analyse;
mod compare;
mod components;
mod config;
mod edit;
mod engine;
mod finding;
mod git;
mod install;
mod marketplace;
mod mask;
mod parse;
mod policy;
mod rules;
mod scan;
mod split;
mod store;
mod tree;
mod watch;

pub use agents::Locations;
pub use engine::LocalEngine;
pub use store::private_folder;
