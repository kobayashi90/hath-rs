//! HentaiAtHome 1.6.6 Rust port.
//!
//! Kept close to the original Java sources; parts of the API surface mirror
//! classes that are not all reached yet, so unused parity helpers are fine.
#![allow(dead_code)]

//! hath-rs — a lightweight Rust reimplementation of the Hentai@Home client.
//!
//! Usage: hath-rs [--setting=value ...]  (same settings keys as the Java
//! client, e.g. --cache-dir=./cache --rescan-cache --disable-logging)

mod bandwidth;
mod cache;
mod client;
mod downloader;
mod gallery;
mod httpd;
mod hvfile;
mod input;
mod out;
mod proxy;
mod rpc;
mod settings;
mod stats;
mod tools;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build tokio runtime");

    rt.block_on(async move {
        client::run(args).await;
    });
}
