#![forbid(unsafe_code)]

//! Handlers HTTP organizados por domínio funcional da API Capiba.

pub mod auth;
pub mod capital;
pub mod health;
pub mod ledger;
pub mod reputation;
pub mod search;
pub mod signals;
pub mod territories;
