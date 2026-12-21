#!/usr/bin/env bash
# Scan one image with Trivy, Grype, OSV-Scanner and Syft (SBOM), all from the
# same docker-archive so every scanner sees the same bytes.
# usage: lh/scan.sh <image-ref> <platform> <outdir>
set -euo pipefail
ref="$1"; platform="$2"; out="$3"
mkdir -p "$out"
if ! docker image inspect "$ref" >/dev/null 2>&1; then
  docker pull --platform "$platform" "$ref"
fi
docker image inspect "$ref" --format '{{.Os}}/{{.Architecture}} {{.Id}} {{json .RepoDigests}}' | tee "$out/image.txt"
tar="$RUNNER_TEMP/img.tar"
docker save -o "$tar" "$ref"

trivy image --quiet --cache-dir "${TRIVY_CACHE:-$HOME/.cache/trivy}" --skip-db-update \
  --scanners vuln --pkg-types os,library --format json -o "$out/trivy.json" --input "$tar"
grype "docker-archive:$tar" -o json --file "$out/grype.json" -q
syft "docker-archive:$tar" -o "syft-json=$out/syft.json" -o "cyclonedx-json=$out/sbom.cdx.json" -q
rc=0; osv-scanner scan image --archive --format json --output "$out/osv.json" "$tar" || rc=$?
echo "osv-scanner exit $rc" >> "$out/image.txt"
[ -s "$out/osv.json" ] || { echo "osv-scanner produced no output (exit $rc)"; exit 1; }
rm -f "$tar"
