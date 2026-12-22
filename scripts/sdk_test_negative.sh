#!/bin/sh
# Contract enforcement regression check for the plugin validator.
#
# Usage: sdk_test_negative.sh <vinbero binary> <dir>...
#
# Every *.c in a given directory is a plugin that violates the contract in one
# way and was built to the *.o next to it. Its "// expect-reject:" line holds a
# text the error of `vinbero plugin validate` must contain. The program is the
# VINBERO_PLUGIN(name) of the file, or the one its "// program:" line names. A
# plugin that passes, or fails for another reason, means the validator
# regressed. An optional "// slot-type:" line names the slot type to validate it
# for.
set -eu

vinbero=$1
shift

check_source() {
	src=$1
	obj="${src%.c}.o"
	name=$(sed -n -e 's,^// program: ,,p' -e 's/^VINBERO_PLUGIN(\([A-Za-z0-9_]*\)).*/\1/p' "$src")
	want=$(sed -n 's,^// expect-reject: ,,p' "$src")
	if [ -z "$name" ] || [ -z "$want" ]; then
		echo "FAIL: $src needs one program (VINBERO_PLUGIN or program:) and an expect-reject: line"
		return 1
	fi
	slot_type=$(sed -n 's,^// slot-type: ,,p' "$src")
	# 1 is a contract violation, 2 a file that cannot be read.
	rc=0
	out=$("$vinbero" plugin validate --prog "$obj" --program "$name" --type "$slot_type" 2>&1) || rc=$?
	if [ "$rc" -ne 1 ]; then
		echo "FAIL: validate exited $rc for $obj, want 1: $out"
		return 1
	fi
	case "$out" in
	*"$want"*)
		echo "OK: $obj rejected: $want"
		;;
	*)
		echo "FAIL: $obj was not rejected for \"$want\": $out"
		return 1
		;;
	esac
}

for dir in "$@"; do
	for src in "$dir"/*.c; do
		check_source "$src"
	done
done
