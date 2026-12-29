#!/bin/bash

set -euxo pipefail

SQLITE_VEC_VERSION="0.1.9"

source /etc/os-release

if [[ "$VERSION_ID" == "12" ]]; then
    sed -i '/^Types:/s/deb/& deb-src/' /etc/apt/sources.list.d/debian.sources
else
    cp /etc/apt/sources.list /etc/apt/sources.list.d/sources-src.list
    sed -i 's|deb http|deb-src http|g' /etc/apt/sources.list.d/sources-src.list
fi

apt-get update
apt-get -yqq build-dep sqlite3 gettext git

mkdir /tmp/sqlite_vec
# Grab the sqlite_vec source code.
wget -nv https://github.com/asg017/sqlite-vec/archive/refs/tags/v${SQLITE_VEC_VERSION}.tar.gz
echo "9823e737d9934dcbe85dff75d3fca81018a9beee803d70fa77b16faab5d61dc9  v${SQLITE_VEC_VERSION}.tar.gz" | sha256sum -c -
tar -zxf v${SQLITE_VEC_VERSION}.tar.gz -C /tmp/sqlite_vec

cd /tmp/sqlite_vec/sqlite-vec-${SQLITE_VEC_VERSION}

mkdir -p vendor
wget -O sqlite-amalgamation.zip https://www.sqlite.org/2026/sqlite-amalgamation-3550000.zip
echo "c3408626159420e3096ff78825648787eb92e3e1250ecbae1ea096cfeb1fd782  sqlite-amalgamation.zip" | sha256sum -c -
unzip sqlite-amalgamation.zip
mv sqlite-amalgamation-3550000/* vendor/
rmdir sqlite-amalgamation-3550000
rm sqlite-amalgamation.zip

# build loadable module
make loadable

# install it
cp dist/vec0.* /usr/local/lib

