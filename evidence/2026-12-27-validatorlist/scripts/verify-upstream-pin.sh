#!/bin/sh
# Verify a read-only upstream tree matches the pinned commit's file hashes.
# Usage: verify-upstream-pin.sh /path/to/upstream
set -eu
UP="${1:?usage: verify-upstream-pin.sh /path/to/upstream}"
echo "pinned commit 0085a1ff885d6a446369cf73a4430f75af22be55"
cd "$UP"
sha256sum -c - <<'EOF'
574b96520e38999a3a3ecd9d326a39ad02f0a1511a72f95a7f86fc34e46f1496  src/xrpld/app/misc/ValidatorList.h
a1499c9c0f43be56ea657b2940701a38898117fb0dbdf83cf481de65cad503d4  src/xrpld/app/misc/detail/ValidatorList.cpp
3eaf20a71423cf609855273aa8fcb7708f18ed9bfd4a5cca3bf37aab334b6755  src/xrpld/app/misc/Manifest.h
daed8b0177f2fbcd041cd6bec075d3b938eb49dde8159e064396106679a007a2  src/xrpld/app/misc/detail/Manifest.cpp
5e80a909b29d3ab5408f913770f331f0bb06ad18bfd4b57b1896c48422fb886b  src/xrpld/app/misc/ValidatorSite.h
d7419ffa15d46d0743e09a0f89f7df31dc6fb150579be4cc502c16129274821b  src/xrpld/app/misc/detail/ValidatorSite.cpp
234e0733e269a964e8344a4e2b9e269f54cd483f48f8f27a8c6b9ac21f685cb2  src/xrpld/overlay/detail/ManifestMessages.h
7638d9992510090d837ebf82fd53af4822fa5b5362bf5f9f34010e80114a8f54  src/xrpld/overlay/detail/ManifestMessageDiscard.h
EOF
echo "upstream pin OK"
