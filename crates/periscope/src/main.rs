//! The `periscope` binary. Subcommands are added phase by phase; for now it
//! only reports its version and serves a placeholder status page so the
//! deployment pipeline has something to run.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--version" | "version") => {
            println!("periscope {VERSION}");
            ExitCode::SUCCESS
        }
        Some("serve") => match serve() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("periscope: {e}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("usage: periscope <version|serve>");
            ExitCode::from(2)
        }
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_owned())
}

/// Placeholder until the real server lands (Phase 6): a static status page.
fn serve() -> std::io::Result<()> {
    let port = env_or("PORT", "8080");
    let listener = TcpListener::bind(format!("0.0.0.0:{port}"))?;
    eprintln!("periscope {VERSION} listening on :{port}");
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf);
        let _ = stream.write_all(response().as_bytes());
    }
    Ok(())
}

fn response() -> String {
    let body = page(
        &env_or("VERSION", VERSION),
        &env_or("GIT_SHA", "unknown"),
        &env_or("CHANNEL", "local"),
    );
    format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn page(version: &str, sha: &str, channel: &str) -> String {
    let sha: String = sha.chars().take(12).collect();
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>up-periscope</title></head>\
<body style=\"font:16px system-ui;max-width:40em;margin:4em auto;line-height:1.5\">\
<h1>up-periscope</h1><p>Open-source code quality, security analysis and AI-assisted code review. Under construction.</p>\
<p style=\"color:#666\">version <code>{}</code> · commit <code>{}</code> · <code>{}</code></p></body></html>",
        escape(version),
        escape(&sha),
        escape(channel)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_escapes_and_truncates() {
        let p = page("<1>", "0123456789abcdef", "dev");
        assert!(p.contains("&lt;1&gt;"));
        assert!(p.contains("0123456789ab<"));
        assert!(!p.contains("0123456789abc"));
    }

    #[test]
    fn response_has_correct_length() {
        let r = response();
        let (head, body) = r.split_once("\r\n\r\n").unwrap();
        assert!(head.contains(&format!("content-length: {}", body.len())));
    }
}
