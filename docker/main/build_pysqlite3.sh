#!/bin/bash

set -euxo pipefail

SQLITE3_VERSION="3.55.0"
PYSQLITE3_VERSION="0.5.3"
PYSQLITE3_COMMIT="67014040e4eb5ab2abc0c7bdcf2dfefea13332ab"

# Install libsqlite3-dev if not present (needed for some base images like NVIDIA TensorRT)
if ! dpkg -l | grep -q libsqlite3-dev; then
  echo "Installing libsqlite3-dev for compilation..."
  apt-get update && apt-get install -y libsqlite3-dev && rm -rf /var/lib/apt/lists/*
fi

# Fetch the pre-built sqlite amalgamation instead of building from source
if [[ ! -d "sqlite" ]]; then
  mkdir sqlite
  cd sqlite

  # Download the pre-built amalgamation from sqlite.org
  # For SQLite 3.55.0, the amalgamation version is 3550000
  SQLITE_AMALGAMATION_VERSION="3550000"
  SQLITE_AMALGAMATION_SHA256="c3408626159420e3096ff78825648787eb92e3e1250ecbae1ea096cfeb1fd782"

  wget https://www.sqlite.org/2026/sqlite-amalgamation-${SQLITE_AMALGAMATION_VERSION}.zip -O sqlite-amalgamation.zip
  echo "${SQLITE_AMALGAMATION_SHA256}  sqlite-amalgamation.zip" | sha256sum -c -
  unzip sqlite-amalgamation.zip
  mv sqlite-amalgamation-${SQLITE_AMALGAMATION_VERSION}/* .
  rmdir sqlite-amalgamation-${SQLITE_AMALGAMATION_VERSION}
  rm sqlite-amalgamation.zip

  cd ../
fi

# Grab the pysqlite3 source code.
if [[ ! -d "./pysqlite3" ]]; then
  git clone https://github.com/coleifer/pysqlite3.git
fi

cd pysqlite3/
git checkout "${PYSQLITE3_COMMIT}"

# Copy the sqlite3 source amalgamation into the pysqlite3 directory so we can
# create a self-contained extension module.
cp "../sqlite/sqlite3.c" ./
cp "../sqlite/sqlite3.h" ./

# Create the wheel and put it in the /wheels dir.
sed -i "s|name='pysqlite3-binary'|name=PACKAGE_NAME|g" setup.py
python3 setup.py build_static
pip3 wheel . -w /wheels
