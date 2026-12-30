#!/bin/sh
# prints the notes of a version from CHANGELOG.md: a link to the diff with the previous version,
# then the section of the version. Prints nothing without the section: release-notes.sh v0.1.0
set -eu
version=${1#v}
section=$(awk -v v="$version" '
  index($0, "## [" v "]") == 1 { on = 1; next }
  on && /^## \[/ { exit }
  on && /^\[[^]]+\]: http/ { exit }
  on { print }
' CHANGELOG.md | sed -e '/./,$!d')
[ -n "$section" ] || exit 0

# "[0.5.0]: https://.../compare/v0.4.0...v0.5.0", the first version has no diff
url=$(awk -v key="[$version]:" '$1 == key && $2 ~ /\/compare\// { print $2; exit }' CHANGELOG.md)
[ -z "$url" ] || printf 'Diff [%s](%s)\n\n' "${url##*/}" "$url"
printf '%s\n' "$section"
