# Notices

CANNLab CLI and gateway are independently maintained. Names and trademarks belong to their respective owners. This repository contains no official extension or platform credentials.

The workspace is distributed under the MIT license. Cargo.lock records exact dependency versions. See LICENSES.txt in the binary release for third-party package information and bundled notices. OpenSSH, Alpine Linux and other runtime components retain their own licenses. SQLite is bundled by libsqlite3-sys.

The release image uses Dockerfile.release with prebuilt Linux musl binaries named server-amd64, server-arm64, runners/amd64 and runners/arm64, plus LICENSE and LICENSES.txt in a clean build context. The default Dockerfile builds from source. The publishing workflow checks the release archive digests and publishes those images to GHCR.
