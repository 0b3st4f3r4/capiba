#![forbid(unsafe_code)]

//! Handlers HTTP organizados por domínio funcional da API Capiba.

pub mod auth;
pub mod capital;
pub mod city_wiki;
pub mod federation;
pub mod health;
pub mod hero_image;
pub mod lakehouse;
pub mod ledger;
pub mod notifications;
pub mod reputation;
pub mod search;
pub mod signals;
pub mod territories;
pub mod vault;
