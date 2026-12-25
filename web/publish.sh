#!/bin/sh
# Puts site/ on the gh-pages branch, which GitHub serves as a website. build.sh has to run first.
set -eu
cd "$(dirname "$0")/.."
[ -f site/index.html ] || { echo "There is no site/ yet. Build it with web/build.sh" >&2; exit 1; }
remote=$(git remote get-url origin)
name=$(git log -1 --format=%an)
address=$(git log -1 --format=%ae)
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
cp -r site/. "$work"
touch "$work/.nojekyll"
cd "$work"
git init --quiet --initial-branch gh-pages
git add .
# This commit is public as well, so it takes the name and address that the project already shows, not the ones of this computer.
git -c "user.name=$name" -c "user.email=$address" commit --quiet --message "Publish the browser version"
git push --quiet --force "$remote" gh-pages
echo "Published. GitHub shows it within a few minutes."
