#!/bin/sh
# gate-mutants-in-ci-teeth.sh -- the matrix gate's own teeth: plant each fault it exists for in a
# scratch copy and require it to go red, require a clean copy to stay green, and require
# "measured nothing" when its subject is gone.
set -eu

REPO="$(cd "$(dirname "$0")/.." && pwd)"
GATE="$REPO/scripts/gate-mutants-in-ci.sh"
[ -x "$GATE" ] || { echo "FAIL: $GATE is missing or not executable"; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
CI="$WORK/repo/.github/workflows/ci.yml"
rc=0

fresh() {
	rm -rf "$WORK/repo"
	mkdir -p "$WORK/repo/.github/workflows" "$WORK/repo/scripts"
	cp "$REPO/.github/workflows/ci.yml" "$CI"
	cp "$REPO"/scripts/mutate-*.py "$WORK/repo/scripts/"
}

# red <what> [the words the gate must say]
red() {
	if out=$(GATE_REPO="$WORK/repo" "$GATE" 2>&1); then
		echo "FAIL: the gate did not catch $1"
		rc=1
	elif ! echo "$out" | grep -q "${2:-FAIL}"; then
		echo "FAIL: for $1 the gate said: $out"
		rc=1
	else
		echo "teeth ok: $1 is caught"
	fi
}

edit() { sed "$1" "$CI" > "$CI.new" && mv "$CI.new" "$CI"; }

fresh
if ! GATE_REPO="$WORK/repo" "$GATE" >/dev/null 2>&1; then
	echo "FAIL: the gate is red on the clean tree"
	rc=1
fi

fresh; edit '/{script: mutate-held,/d'; red "a script taken out of the matrix" "not in the matrix"
fresh; edit 's/{script: mutate-split}/{script: mutate-split}\n          - {script: mutate-gone}/'; red "an entry for no file" "there is no"
fresh; edit '/part: 2\/2}/d'; red "half of a script's parts taken out" "parts once"
fresh; edit 's/part: 2\/2}/part: 1\/2}/'; red "one part twice and the other never" "parts once"
fresh; sed 's/(m - 1) % n == i - 1/(m - 1) % n == 0/' "$REPO/scripts/mutate-ownbot.py" > "$WORK/repo/scripts/mutate-ownbot.py"
red "parts that are not the whole list" "each once"
fresh; edit 's/{0}. , matrix.part/{0}, matrix.nothing/; s/run: python3 scripts\/\${{ matrix.script }}.py.*/run: python3 scripts\/mutate-held.py/'
red "a matrix that is not what runs" "does not run"
fresh; rm "$WORK/repo/scripts"/mutate-*.py; red "no scripts at all" "measured nothing"
fresh; edit '/- {script:/d'; red "an empty matrix" "measured nothing"
fresh; rm "$CI"; red "no workflow" "measured nothing"

exit $rc
