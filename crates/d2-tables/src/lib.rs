//! The installed game tables the protocol and save layouts read.
//!
//! - [`SaveTables`] and its columns ([`StatColumns`], [`BaseColumns`]): what a conditional layout looks up (the
//!   generated item and character stat layouts). A table loader implements it; no game data is embedded.
//! - [`calc`]: the formula cell compiler and bytecode evaluator for skill, missile and item formulas.
//! - [`table`]: a tab-separated .txt table.
//! - [`classic114`]: finds the classic 1.14d itemstatcost.txt in an installed classic game.
//! - [`txt_tables`]: [`SaveTables`] read from a directory of .txt tables (the D2R tables are .txt files).

pub mod calc;
pub mod classic114;
mod columns;
pub mod profile;
pub mod table;
pub mod txt_tables;

pub use columns::*;
pub use profile::DataProfile;
pub use txt_tables::TxtSaveTables;
