//! Thin entry point: all composition lives in the `app_lib` library (lib.rs).
//! `windows_subsystem = "windows"` hides the console in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    app_lib::run()
}
