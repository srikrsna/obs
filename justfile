@all: format lint test

alias fmt := format

@format:
    just golangci-lint fmt
    just --unstable --fmt

@lint:
    just golangci-lint run
    go fix ./...

[positional-arguments]
@golangci-lint *args='':
    docker run --rm -t -v $(pwd):/app -w /app \
    --user $(id -u):$(id -g) \
    -v $(go env GOCACHE):/.cache/go-build -e GOCACHE=/.cache/go-build \
    -v $(go env GOMODCACHE):/.cache/mod -e GOMODCACHE=/.cache/mod \
    -v ~/.cache/golangci-lint:/.cache/golangci-lint -e GOLANGCI_LINT_CACHE=/.cache/golangci-lint \
    golangci/golangci-lint:$(cat .golangci-lint-version) golangci-lint $@

@test:
    go test ./... -race -timeout 60s
