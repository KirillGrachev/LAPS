# Tauri opener 2.7.3 local backport

Base: official crates.io package tauri-plugin-opener 2.7.3, SHA-256
54592c6718b42ab198bf11bda6a428a3553ca2f2f8e506df56f6a063ec328331.
Original source commit 8c588be430d803019702f401e80b7cd5f1949aea (see .cargo_vcs_info.json).
Original Tauri copyright headers and dual MIT/Apache-2.0 licenses retained; Windows, macOS,
mobile implementation and permission/build assets unchanged.

Local Linux/BSD migration: zbus 6.11.1 (MSRV 1.89) removes the old unmaintained standalone
zvariant packages. The one-shot D-Bus connection stays inside block_on on a dedicated
thread, preserving FileManager1 ShowItems and the existing first-item fallback.
The previous portal call had its service/interface reversed and sent a string instead
of a file descriptor. The corrected OpenDirectory contract is (s,h,a{sv}) -> o as
specified by https://github.com/flatpak/xdg-desktop-portal/blob/main/data/org.freedesktop.portal.OpenURI.xml (XML blob b5d2d36a9475e891bf6cbb99ce1fbc6a0140b5ef).
Open the canonicalized file/directory read-only without following a replacement symlink,
use nonblocking flags to avoid a FIFO blocking the open, and validate both path and descriptor
types. The LAPS audit command still falls back to opening its containing directory if reveal fails.

This is a local maintenance patch, not an official Tauri release. Remove it once an official
compatible release migrates zbus and passes the same tests. The original archive Cargo.lock
and Cargo.toml.orig are not included; src-tauri/Cargo.lock is the sole authoritative lock.
upstream.cdx.json retains conservative advisory coverage of the official crate identity
that is not a registry dependency in this local build. Its hash identifies the original archive.

Removed one whitespace-only indentation line from the original CHANGELOG.md to pass git diff --check.
