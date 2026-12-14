// ABA (A Better Antivirus), Rust port for Windows.
// Copyright (C) 2026 Vulnix (original Go code).
// This is a derived work of https://github.com/vulnix0x4/a-better-antivirus (commit b2bbf14),
// licensed under GPL-3.0. See LICENSE.
//
// One module per Go package under `internal/`. Modules are added as they are
// ported, following the layer order in PORT-STATUS.md.

pub mod alerts;
pub mod app;
pub mod appapi;
pub mod autopsy;
pub mod baits;
pub mod canary;
pub mod classify;
pub mod cli;
pub mod clipbait;
pub mod config;
pub mod detect;
pub mod dnsclient;
pub mod doctor;
pub mod engine;
pub mod etw;
pub mod evtlog;
pub mod gofs;
pub mod gojson;
pub mod httpx;
pub mod install;
pub mod instant;
pub mod logx;
pub mod minertrap;
pub mod netguard;
pub mod netrec;
pub mod netshield;
pub mod notify;
pub mod origin;
pub mod paths;
pub mod platform;
pub mod procinfo;
pub mod provenance;
pub mod recorder;
pub(crate) mod regkey;
pub mod report;
pub mod respond;
pub mod service;
pub mod session;
pub mod svcctl;
pub mod trust;
pub mod ui;
pub mod undo;
pub mod update;
pub mod winsec;
