// Copyright 2026 Luca Becci
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic cross-platform child fixture for portable workspace tests.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::Path;
use std::process::exit;

fn main() {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("noop") => {}
        Some("exit") => {
            let code = args
                .next()
                .and_then(|value| value.parse::<i32>().ok())
                .unwrap_or(1);
            exit(code);
        }
        Some("write") => {
            let path = args.next().expect("path");
            let content = args.next().unwrap_or_default();
            if let Some(parent) = Path::new(&path).parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).expect("create parent");
                }
            }
            fs::write(&path, content).expect("write file");
        }
        Some("delete") => {
            let path = args.next().expect("path");
            fs::remove_file(&path).expect("delete file");
        }
        Some("batch") => {
            // Applies a sequence of mutations: add, equal-size modify, delete,
            // secret edit, and .git edit, then exits with optional code.
            fs::create_dir_all("nested/dir").expect("create nested dir");
            fs::write("nested/dir/zeta.txt", "NEW_SECRET_CANARY_ALPHA").expect("add zeta");
            fs::write("alpha.txt", "NEW_SECRET_CANARY_BETA").expect("add alpha");
            fs::write("same_size.txt", "BBBB").expect("equal size edit");
            fs::remove_file("removed.txt").expect("delete removed");
            fs::write(".env", "API_KEY=DO_NOT_PERSIST_SECRET_VALUE").expect("edit .env");
            fs::create_dir_all(".git").expect("create .git");
            fs::write(".git/HEAD", "ref: refs/heads/main\n").expect("edit .git/HEAD");
            if let Some(code_str) = args.next() {
                let code = code_str.parse::<i32>().unwrap_or(1);
                exit(code);
            }
        }
        _ => exit(2),
    }
}
