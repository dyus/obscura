#!/usr/bin/env bash
# Computes the fork's version: <describe>+fork.<N>.
#
# <describe> is `git describe --tags --match 'v*' HEAD` without the leading v:
# the nearest upstream v* tag, its distance and the short sha of HEAD. <N> is
# the number of commits of the series, `git rev-list --count` from the
# merge-base with the upstream ref to HEAD. The upstream ref comes from the
# environment variable FORK_UPSTREAM_REF and defaults to upstream/main.
# The fork carries the series and the tags, so the workflow fetches the
# public upstream main into refs/remotes/upstream/main before calling this
# script; the script itself only needs the ref to resolve.
#
# usage: version.sh [--expect-tag <tag>]
#   --expect-tag <tag>  succeed only when <tag> equals fork/<version>
set -euo pipefail

die() {
    printf 'version.sh: %s\n' "$1" >&2
    exit 1
}

expect_tag=''
while [ "$#" -gt 0 ]; do
    case "$1" in
    --expect-tag)
        [ "$#" -ge 2 ] || die '--expect-tag needs a value'
        expect_tag=$2
        shift 2
        ;;
    *)
        die "unknown argument: $1"
        ;;
    esac
done

# Both git calls below need a checkout; outside one the version is unknown.
git rev-parse --is-inside-work-tree >/dev/null 2>&1 ||
    die 'not inside a git checkout'

upstream_ref=${FORK_UPSTREAM_REF:-upstream/main}

if ! describe="$(git describe --tags --match 'v*' HEAD)"; then
    die 'git describe found no v* tag reachable from HEAD; fetch the upstream tags'
fi
# The version drops the tag's leading v; build.rs strips a leading v again,
# so the two sides of a release can never disagree about it.
describe=${describe#v}

if ! base="$(git merge-base "$upstream_ref" HEAD)"; then
    die "cannot compute the merge-base with $upstream_ref (set FORK_UPSTREAM_REF)"
fi
series="$(git rev-list --count "$base..HEAD")"

version="${describe}+fork.${series}"

if [ -n "$expect_tag" ] && [ "$expect_tag" != "fork/$version" ]; then
    die "the tag $expect_tag does not match the version $version: a tag and a version that disagree must fail the build"
fi

printf '%s\n' "$version"
