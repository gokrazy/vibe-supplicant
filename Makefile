.PHONY: all test install vendorhash check hooks

all: install

test:
	go vet ./...
	go test -race -fullpath ./...
	go tool staticcheck ./...

install: test
	CGO_ENABLED=0 go install . ./cmd/...

# vendorhash: update vendorHash in nix/package.nix after go.mod or go.sum changed.
vendorhash:
	scripts/update-vendorhash

# check: build the Nix package and run the NixOS VM tests (needs KVM).
check:
	nix flake check -L

# hooks: install the pre-commit hook, which runs vendorhash when needed.
hooks:
	install -m 755 scripts/pre-commit .git/hooks/pre-commit
