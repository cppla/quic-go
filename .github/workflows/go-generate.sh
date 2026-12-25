#!/usr/bin/env bash

set -e

# delete all go-generated files (that adhere to the comment convention)
git grep -zl '^// Code generated .* DO NOT EDIT\.$' -- '*.go' | xargs -0 rm -f

# First regenerate the UDP send buffer helper.
# If it doesn't exist, the following mockgen calls will fail.
go generate -run "buffers_write.go" ./internal/udp
# now generate everything
go generate ./...

# Check if any files were changed
git diff --exit-code || (
    echo "Generated files are not up to date. Please run 'go generate ./...' and commit the changes."
    exit 1
)
