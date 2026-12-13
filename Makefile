REPO_OWNER=optionfactory
REPO_NAME=oidc-login

SHELL=/bin/bash -o pipefail

build:
	@cargo build

build-release:
	@cargo build --release --target x86_64-unknown-linux-musl --all-features

check:
	@cargo clippy --no-default-features --all-targets -- -D warnings
	@cargo clippy --no-default-features --features ureq --all-targets -- -D warnings
	@cargo clippy --all-targets -- -D warnings

test:
	@cargo test --no-default-features
	@cargo test --no-default-features --features ureq
	@cargo test

# the dependencies with a newer version: first the ones Cargo.toml holds back, then the ones Cargo.lock does
check-updates:
	#cargo install cargo-edit
	@echo "checking for upgrades..."
	@echo ""
	@cargo upgrade --dry-run
	@echo ""
	@echo "checking for updates..."
	@echo ""
	@cargo update --dry-run

clean:
	-@rm -rf target/

# the release is tagged on the commit GitHub has: only a clean tree, with master pushed
pushed:
	@git diff --quiet HEAD || { echo "uncommitted changes: commit them first"; exit 1; }
	@git fetch -q origin master
	@[ "$$(git rev-parse HEAD)" = "$$(git rev-parse origin/master)" ] || { echo "master is not pushed: push it first"; exit 1; }

# a library: the release is the tag; `cargo publish` stays a step of its own
publish-github: pushed check test
	$(eval VERSION=v$(shell cargo metadata --format-version=1 --no-deps | jq -r '.packages[0].version'))
	@cargo publish --dry-run
	@gh release create "$(VERSION)" \
		--repo "$(REPO_OWNER)/$(REPO_NAME)" \
		--title "$(VERSION)" \
		--target "$$(git rev-parse HEAD)" \
		--notes ""

.PHONY: build build-release check test check-updates clean pushed publish-github
