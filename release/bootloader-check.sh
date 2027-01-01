#!/bin/sh
# KasSigner — Air-gapped offline signing device for Kaspa
# Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
# License: GPL-3.0-or-later
#
# The settings a bootloader is built with, held to the ones asked for: the
# release build runs it on what ESP-IDF wrote for each chip. ESP-IDF's
# settings tool only notes a name it does not know, and goes on with its own
# default, so a setting misspelled here or gone from a later ESP-IDF would
# otherwise change a Secure Boot bootloader and stop nothing.
#
#   sh release/bootloader-check.sh <sdkconfig.defaults> <sdkconfig>
#
#   CONFIG_X=value            the second file must have that very line. ESP-IDF
#                             v6.1's tool (`esp-idf-kconfig` 3.11 to 3.15)
#                             writes a value back as it was given, quotes and
#                             the digits of `0xC000` included, and an old name
#                             ESP-IDF has renamed under both names.
#   # CONFIG_X is not set     the second file must not give X a value. It may
#                             not name X at all: a setting another one hides
#                             is not written, as `BOOTLOADER_COMPILE_TIME_DATE`
#                             is not where the build is reproducible.
#
# Every setting that fails is named. A line of the first file that is neither
# of the two, nor a comment, fails as well: ESP-IDF might read it another way.

set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: sh release/bootloader-check.sh <sdkconfig.defaults> <sdkconfig>" >&2
    exit 2
fi
ASKED="$1"
WROTE="$2"
for file in "$ASKED" "$WROTE"; do
    if [ ! -s "$file" ]; then
        echo "$file: not there, or empty" >&2
        exit 1
    fi
done

seen=0
status=0
bad() {
    echo "$ASKED: $1" >&2
    status=1
}

while IFS= read -r line || [ -n "$line" ]; do
    if printf '%s\n' "$line" | grep -qE '^CONFIG_[A-Z0-9_]+=.'; then
        seen=$((seen + 1))
        name="${line%%=*}"
        if ! grep -qxF -e "$line" "$WROTE"; then
            have="$(grep -E "^($name=|# $name is not set\$)" "$WROTE" || true)"
            bad "$name: asked for '$line', written: '${have:-nothing}'"
        fi
    elif printf '%s\n' "$line" | grep -qE '^# CONFIG_[A-Z0-9_]+ is not set$'; then
        seen=$((seen + 1))
        name="${line#\# }"
        name="${name% is not set}"
        if have="$(grep -E "^$name=" "$WROTE")"; then
            bad "$name: asked to be off, written: '$have'"
        fi
    elif printf '%s\n' "$line" | grep -qE '^[[:space:]]*($|#)' &&
        ! printf '%s\n' "$line" | grep -qE '^[[:space:]]*#[[:space:]]*CONFIG_'; then
        : # A comment, or an empty line.
    else
        bad "not a setting ESP-IDF would write: '$line'"
    fi
done < "$ASKED"

if [ "$seen" -eq 0 ]; then
    bad "no setting in it"
fi
[ "$status" -eq 0 ] && echo "$ASKED: $seen settings, as asked"
exit "$status"
