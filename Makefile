.PHONY: fmt fmt-check lint test cov deny doc ci check

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

lint:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo nextest run --workspace

cov:
	cargo llvm-cov --workspace --fail-under-lines 80

deny:
	cargo deny check

doc:
	RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

ci: fmt-check lint test cov deny doc

check: ci
