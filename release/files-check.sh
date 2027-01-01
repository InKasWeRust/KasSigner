#!/bin/sh
# KasSigner — Air-gapped offline signing device for Kaspa
# Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
# License: GPL-3.0-or-later
#
# The files of a release, held to the list below before they are hashed. The
# hash list is made from whatever the build left, and so names only that: a
# board that a later edit stops building would leave a shorter list that
# checks as well as a whole one.
#
#   sh release/files-check.sh <output folder> <version>
#
# A name missing, one that is not a file or is empty, and one that is not on
# the list each fail, and each is named. `SHA256SUMS` and `SIGN.TXT` are not
# on it, being made after this runs. A file added to a release is added here,
# to the Dockerfile's list and to `REPRODUCIBLE.md`.

set -eu

if [ "$#" -ne 2 ] || [ -z "$2" ]; then
    echo "usage: sh release/files-check.sh <output folder> <version>" >&2
    exit 2
fi
DIR="$1"
V="$2"
if [ ! -d "$DIR" ]; then
    echo "$DIR is not a folder" >&2
    exit 1
fi

NAMES="COPYING
THIRD_PARTY_NOTICES
kassigner-$V-m5stack.bin
kassigner-$V-m5stack-full.bin
kassigner-$V-waveshare-ff.bin
kassigner-$V-waveshare-ff-full.bin
kassigner-$V-waveshare-af.bin
kassigner-$V-waveshare-af-full.bin
kassigner-$V-p4.bin
kassigner-$V-p4-full.bin
kassigner-$V-p4v3.bin
kassigner-$V-p4v3-full.bin
kassigner-$V-esp32s3-secure-bootloader.bin
kassigner-$V-esp32p4-secure-bootloader.bin
kassigner-$V-esp32p4v3-secure-bootloader.bin
kassigner-$V-partition-table.bin
kassigner-$V-partition-table-p4-secure.bin
kassigner-sdk-$V-web.tar.gz
kassigner-sdk-$V-bindings.tar.gz"

status=0
while IFS= read -r name; do
    if [ ! -e "$DIR/$name" ]; then
        echo "$name: missing" >&2
        status=1
    elif [ ! -f "$DIR/$name" ] || [ ! -s "$DIR/$name" ]; then
        echo "$name: empty, or not a file" >&2
        status=1
    fi
done <<LIST
$NAMES
LIST

have="$(ls -A "$DIR")"
while IFS= read -r name; do
    [ -n "$name" ] || continue
    if ! printf '%s\n' "$NAMES" | grep -qxF -e "$name"; then
        echo "$name: not on the list in release/files-check.sh" >&2
        status=1
    fi
done <<LIST
$have
LIST

[ "$status" -eq 0 ] && echo "$DIR: the release's $(printf '%s\n' "$NAMES" | wc -l | tr -d ' ') files, as named"
exit "$status"
