#!/bin/sh
set -eu

# A cold cache can take more than ten minutes to load and analyze packages on
# shared runners. Allow time for that while keeping parallelism bounded.
export GOMAXPROCS=${GOMAXPROCS:-2}
mkdir -p .artifacts/lint
go version > .artifacts/lint/environment.txt
go env GOOS GOARCH GOFLAGS GOCACHE GOPATH >> .artifacts/lint/environment.txt
cat /proc/loadavg >> .artifacts/lint/environment.txt
golangci-lint run --config .golangci.yml --timeout 20m --concurrency "$GOMAXPROCS" --verbose > .artifacts/lint/output.txt 2>&1 || {
    status=$?
    cat .artifacts/lint/output.txt
    exit "$status"
}
cat .artifacts/lint/output.txt
