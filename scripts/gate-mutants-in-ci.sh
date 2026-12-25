#!/bin/sh
# gate-mutants-in-ci.sh -- CI runs every mutant, once.
#
# The mutant scripts run as a matrix in .github/workflows/ci.yml. This holds the matrix to the scripts:
# every scripts/mutate-*.py is in it once, whole or in parts that together are its whole list exactly
# once, and every entry names a script that is there.
set -eu

REPO="${GATE_REPO:-$(cd "$(dirname "$0")/.." && pwd)}"
CI="$REPO/.github/workflows/ci.yml"
fail() { echo "FAIL: $*"; exit 1; }

[ -f "$CI" ] || fail "measured nothing: no $CI"
entries=$(sed -n 's/^ *- {script: \([a-z0-9-]*\)\(, part: \([0-9]*\/[0-9]*\)\)\{0,1\}}$/\1 \3/p' "$CI")
[ -n "$entries" ] || fail "measured nothing: the matrix in ci.yml has no entry"
# shellcheck disable=SC2016 # the text of the workflow, not of this shell
grep -qF 'run: python3 scripts/${{ matrix.script }}.py ${{ matrix.part' "$CI" ||
	fail "ci.yml does not run the matrix entry it names"

found=0
for f in "$REPO"/scripts/mutate-*.py; do
	[ -f "$f" ] || continue
	found=$((found + 1))
	name=$(basename "$f" .py)
	parts=$(echo "$entries" | awk -v s="$name" '$1 == s { print ($2 == "" ? "whole" : $2) }')
	[ -n "$parts" ] || fail "$name is not in the matrix, so CI never runs it"
	[ "$parts" = whole ] && continue
	n=$(echo "$parts" | head -1 | cut -d/ -f2)
	want=$(i=1; while [ "$i" -le "$n" ]; do echo "$i/$n"; i=$((i + 1)); done)
	[ "$(echo "$parts" | sort)" = "$(echo "$want" | sort)" ] ||
		fail "$name is in the matrix as $(echo $parts), not each of its $n parts once"
	whole=$(python3 "$f" --list | sort -n)
	together=$(for p in $parts; do python3 "$f" --part "$p" --list; done | sort -n)
	[ -n "$whole" ] || fail "measured nothing: $name lists no mutant"
	[ "$together" = "$whole" ] || fail "the parts of $name are not its mutants, each once"
done
[ "$found" -gt 0 ] || fail "measured nothing: no scripts/mutate-*.py"

for name in $(echo "$entries" | awk '{ print $1 }' | sort -u); do
	[ -f "$REPO/scripts/$name.py" ] || fail "the matrix names $name, and there is no scripts/$name.py"
done
echo "OK: the matrix runs each of the $found mutant scripts once"
