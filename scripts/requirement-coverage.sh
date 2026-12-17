#!/bin/sh
# Classifies every ISO 15118-2 [V2G2-nnn] and ISO 15118-20 [V2G20-nnnn]
# requirement this repository cites by what stands behind the citation:
#
#   tested       cited in tests/ or inside a `#[cfg(test)]` module, and in src/
#   implemented  cited in src/ outside tests, and in no test
#   tested-only  cited in a test and nowhere in src/
#   cited-only   cited only in documentation (README, site, examples, CHANGELOG)
#
# The s2n-quic "duvet" idea at the size this crate needs. It sits on top of
# scripts/verify-citations.sh, which checks that each number names a requirement
# the standard defines; this one asks what the repository does about it.
#
# The bound, stated: a citation in a test shows that a test *names* the
# requirement, not that it covers every clause of it. Reading the test is still
# the review. Set ISO15118_COVERAGE_LIST=1 to print each requirement's class.
#
# `tests/claims.rs` applies the same classification and fails `cargo test` on
# any implemented-only requirement; this script is the readable report.
#
# Needs nothing but a POSIX shell, grep and awk, so it runs anywhere — CI
# included. Exits non-zero when ISO15118_COVERAGE_STRICT is set and any
# requirement cited in src/ is named by no test.
set -eu

BASE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$BASE"

# Citations in src/, split at each file's first `#[cfg(test)]`: lines after it
# are test code.
src_cites() {
    want="$1"
    find src -name '*.rs' -not -path 'src/generated/*' | while read -r f; do
        awk -v want="$want" -v pat="$pattern" '
            /#\[cfg\(test\)\]/ { in_test = 1 }
            {
                line = $0
                while (match(line, pat)) {
                    id = substr(line, RSTART, RLENGTH)
                    if ((want == "test") == (in_test == 1)) print id
                    line = substr(line, RSTART + RLENGTH)
                }
            }' "$f"
    done
}

count() { [ -z "$1" ] && echo 0 || printf '%s\n' "$1" | wc -l | tr -d ' '; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
untested=0

for generation in V2G2 V2G20; do
    pattern="$generation-[0-9]+"
    src_cites impl | sort -u > "$tmp/impl"
    { src_cites test; grep -rhoE "$pattern" tests 2>/dev/null || true; } | sort -u > "$tmp/test"
    grep -rhoE "$pattern" README.md CHANGELOG.md site/content examples 2>/dev/null | sort -u > "$tmp/docs" || true
    cat "$tmp/impl" "$tmp/test" "$tmp/docs" | sort -u > "$tmp/all"

    tested=$(comm -12 "$tmp/impl" "$tmp/test")
    implemented=$(comm -23 "$tmp/impl" "$tmp/test")
    tested_only=$(comm -13 "$tmp/impl" "$tmp/test")
    cited_only=$(sort -u "$tmp/impl" "$tmp/test" | comm -13 - "$tmp/docs")

    if [ -n "${ISO15118_COVERAGE_LIST:-}" ]; then
        for class in tested implemented tested_only cited_only; do
            eval "ids=\$$class"
            [ -n "$ids" ] && printf '%s\n' "$ids" | sed "s/^/$class  /"
        done
    fi

    n=$(count "$implemented")
    untested=$((untested + n))
    echo "$(count "$(cat "$tmp/all")") distinct [$generation-n] cited:"
    echo "  tested       $(count "$tested")   in src/ and in a test"
    echo "  implemented  $n   in src/, named by no test"
    echo "  tested-only  $(count "$tested_only")   in a test, not in src/"
    echo "  cited-only   $(count "$cited_only")   in documentation only"
done

if [ -n "${ISO15118_COVERAGE_STRICT:-}" ] && [ "$untested" -gt 0 ]; then
    echo "$untested requirement(s) cited in src/ are named by no test" >&2
    exit 1
fi
