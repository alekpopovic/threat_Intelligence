#!/bin/sh
set -eu
base=$(mktemp -d)
trap 'rm -rf "$base"' EXIT
git archive 535abab lib | tar -x -C "$base"
bundle exec ruby -W0 -I"$base/lib" benchmark/scoring.rb >"$base/original"
bundle exec ruby -Ilib benchmark/scoring.rb >"$base/current"
diff -u "$base/original" "$base/current" || test "$?" = 1
