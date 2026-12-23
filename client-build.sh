#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
dest=$1
mkdir -p "$dest"
for platform in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64; do
  os=${platform%/*}
  arch=${platform#*/}
  suffix=""
  if [[ $os == windows ]]; then suffix=.exe; fi
  GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags="-s -w" -o "$dest/cannlab-$os-$arch$suffix" ./cmd/cannlab
done
