#!/bin/sh
# Puts site/ on the gh-pages branch, which GitHub serves as a website.
set -eu
cd "$(dirname "$0")/.."
remote=$(git remote get-url origin)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -r site/. "$work"
touch "$work/.nojekyll"
cd "$work"
git init --quiet --initial-branch gh-pages
git add .
git commit --quiet --message "Publish the browser version"
git push --quiet --force "$remote" gh-pages
