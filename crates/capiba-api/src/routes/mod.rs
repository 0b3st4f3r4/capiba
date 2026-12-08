#![forbid(unsafe_code)]

//! HTTP handlers organized by Capiba API functional domain.

pub mod auth;
pub mod capital;
pub mod city_wiki;
pub mod federation;
pub mod health;
pub mod hero_image;
pub mod lakehouse;
pub mod ledger;
pub mod notifications;
pub(crate) mod privacy;
pub mod regions;
pub mod reputation;
pub mod safe_channel;
pub mod search;
pub mod signals;
pub mod territories;
pub mod vault;
