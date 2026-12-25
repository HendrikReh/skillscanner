//! Finds and analyses AI agent skills and plugins. Nothing that is scanned is ever run, imported or
//! installed on this computer. If a request asks for a trial, the item runs in a virtual machine that
//! exists only for that. The network is used only to read a git repository, for the online checks
//! that a request names, and to download the system for the virtual machine.

mod actions;
mod agents;
mod analyse;
mod compare;
mod components;
mod config;
mod edit;
mod engine;
mod evaluate;
mod finding;
mod git;
mod install;
mod marketplace;
mod mask;
mod online;
mod parse;
#[cfg(test)]
mod parser_fuzz;
mod policy;
mod rules;
mod scan;
mod split;
mod store;
mod tree;
mod trial;
mod watch;

pub use agents::Locations;
pub use engine::LocalEngine;
pub use store::private_folder;
