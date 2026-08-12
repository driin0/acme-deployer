#!/bin/sh
set -e

git pull

docker compose build
docker compose up -d --force-recreate

echo "Deploy complete."
