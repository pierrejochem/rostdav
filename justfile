# Development commands for Rostdav. `just` without arguments lists all.

default:
    @just --list

# Server lokal starten (Pretty-Logs, Daten in ./data)
run *ARGS:
    ROSTDAV_LOG__FORMAT=pretty ROSTDAV_LOG__LEVEL=info,rostdav=debug cargo run -p rostdav -- serve {{ARGS}}

# Formatting, Clippy and tests - before every commit
check:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    node --test crates/rostdav-web/tests/js/phone.test.mjs crates/rostdav-web/tests/js/move.test.mjs

# Code formatieren
fmt:
    cargo fmt --all

# Nur Tests
test *ARGS:
    cargo test --workspace {{ARGS}}

# Coverage-guided fuzzing (nightly, cargo-fuzz): just fuzz paths 60
fuzz target seconds="60":
    cd fuzz && cargo +nightly fuzz run {{target}} -- -max_total_time={{seconds}}

# Smoke test against the built debug binary
smoke:
    cargo build -p rostdav
    scripts/smoke.sh ./target/debug/rostdav

# Dependencies, licenses, security advisories
deny:
    cargo deny check advisories licenses bans sources

# Wirksame Konfiguration anzeigen
config:
    cargo run -q -p rostdav -- check-config

# Delete local data (asks for confirmation)
[confirm("Really delete local ./data?")]
clean-data:
    rm -rf ./data

# Documentation site (needs Zola 0.21): build into site/public, or preview at http://127.0.0.1:1111
site:
    python3 scripts/site-sync.py
    cd site && zola build

site-serve:
    python3 scripts/site-sync.py
    cd site && zola serve

# Full pre-commit proof: just check, smoke, then build the container image and run the Playwright UI checks in it
verify: check smoke
    scripts/verify.sh
