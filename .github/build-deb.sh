#!/bin/bash
# Builds the release package in the Ubuntu container of the release workflow. Both the build and the reproduce job run
# it, so a second build on another runner can only match the first if the build is deterministic and neither runner
# was tampered with.
#
#   build-deb.sh deps      install the build dependencies
#   build-deb.sh package   write the changelog entry and build dist/*.deb and dist/*.buildinfo
#
# package needs TAG (vX.Y.Z), RELEASE (NN.NN) and COMMIT_TIME (the tagged commit's time, so that rebuilds are
# byte-identical).
set -euo pipefail

case "${1:-}" in
deps)
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y --no-install-recommends build-essential \
    debhelper dpkg-dev libpam0g-dev libcurl4-openssl-dev \
    nlohmann-json3-dev libgtest-dev python3 binutils
  ;;
package)
  # Only plain X.Y.Z: "1.2.3-rc1" would sort above "1.2.3" in dpkg.
  echo "$TAG" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' ||
    { echo "tag $TAG is not vX.Y.Z" >&2; exit 1; }
  [ -n "$COMMIT_TIME" ] || { echo "no commit time for $TAG" >&2; exit 1; }
  {
    echo "pam-entra-sudo (${TAG#v}~ubuntu${RELEASE}) unstable; urgency=medium"
    echo
    echo "  * Release ${TAG}."
    echo
    echo " -- Matchory GmbH <security@matchory.com>  $(date -R -d "$COMMIT_TIME")"
  } > debian/changelog
  dpkg-buildpackage -b -us -uc
  test/check_package.sh ../pam-entra-sudo_*.deb
  mkdir dist
  # GitHub turns "~" in asset names into "."; rename first so that
  # SHA256SUMS lists the names the assets really have.
  for f in ../pam-entra-sudo_*.deb ../pam-entra-sudo_*.buildinfo; do
    name=$(basename "$f")
    mv "$f" "dist/$(echo "$name" | tr '~' '.')"
  done
  ;;
*)
  echo "usage: $0 deps|package" >&2
  exit 2
  ;;
esac
