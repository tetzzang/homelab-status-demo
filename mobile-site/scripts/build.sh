#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
test -f .openai/hosting.json
node --input-type=module -e 'import {readFileSync} from "node:fs";const h=JSON.parse(readFileSync(".openai/hosting.json","utf8")); if(!h.project_id||h.static||h.d1!=="DB")throw Error("Require a worker manifest with project_id and d1:DB");'
mkdir -p dist/server dist/.openai dist/drizzle
cp worker/index.js dist/server/index.js
cp .openai/hosting.json dist/.openai/hosting.json
cp drizzle/*.sql dist/drizzle/
echo 'Built private status Worker with D1 migrations'
