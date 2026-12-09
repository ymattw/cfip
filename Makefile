export PATH := $(HOME)/.cargo/bin:/opt/homebrew/opt/rustup/bin:$(PATH)

.PHONY: build test clippy fmt linux-x86_64 linux-aarch64 linux-i686 clean

build: test
	cargo build --release

test:
	cargo test

clippy:
	cargo clippy --all-targets -- -D warnings

fmt:
	cargo fmt --check

linux-x86_64:
	cargo zigbuild --release --target x86_64-unknown-linux-musl

linux-aarch64:
	cargo zigbuild --release --target aarch64-unknown-linux-musl

linux-i686:
	cargo zigbuild --release --target i586-unknown-linux-musl

clean:
	cargo clean
