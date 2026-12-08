# shellcheck shell=bash disable=SC2034
#
# How every Python lock is resolved. Sourced by compile_requirements.sh, which
# writes and checks the locks, and by upgrade_vulnerable_requirements.sh, which
# moves the vulnerable pins in them. Both must resolve the same way, or the
# upgrade writes a lock the check then calls stale: with "3.11" in one and
# "3.11.16" in the other, every weekly security upgrade failed the check on
# async-timeout and tomli and its pull request was never opened.

# The eight services, and one lock that is not a service: `ci-tools`, the test
# runner and linters the workflows install (tests/ci-tools/requirements.in).
SERVICES=(agents cspm data guardian identity responder sensor tools ci-tools)

# Directory that holds a lock's requirements.in and requirements.txt.
lock_dir() {
  case "$1" in
    ci-tools) echo "tests/ci-tools" ;;
    *) echo "open-security-$1" ;;
  esac
}

# The patch level matters, not only the minor: "3.11" means 3.11.0 to uv, and
# a marker such as redis's `async-timeout; python_full_version < "3.11.3"` then
# keeps a package the images never install. Dependabot resolves its pip-group
# PRs on a current 3.11.x and drops it, so every such PR failed --check on the
# locks that depend on redis. This is the interpreter in the pinned
# python:3.11-slim digest the Dockerfiles build from (`python -V` in that
# image); move it when that digest moves to another 3.11 patch release.
PYTHON_VERSION="3.11.16"

# Resolve for the platform the images actually run on, not the developer's.
# Compiled on macOS without this, the sensor lock picked up pyobjc-core, whose
# build refuses to run anywhere else ("PyObjC requires macOS to build") -- so
# the lock installed cleanly for whoever generated it and broke every Linux
# image build. It also means the same requirements.in produces the same lock
# from a laptop and from CI.
PYTHON_PLATFORM="linux"
