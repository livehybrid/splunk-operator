#!/usr/bin/env bash
# Scan one image with Trivy, Grype, OSV-Scanner and Syft (SBOM), all from the
# same docker-archive so every scanner sees the same bytes.
# usage: lh/scan.sh <image-ref> <platform> <outdir>
set -euo pipefail
ref="$1"; platform="$2"; out="$3"
mkdir -p "$out"
local=local/scan:target
if docker image inspect "$ref" >/dev/null 2>&1; then
  docker tag "$ref" "$local"
  echo "local build $ref" > "$out/image.txt"
else
  # Resolve the per-platform manifest from the index, so we scan exactly the
  # bytes a node of that architecture pulls (and docker save works).
  repo="${ref%@*}"; last="${repo##*/}"; [[ $last == *:* ]] && repo="${repo%:*}"
  pd=$(docker buildx imagetools inspect --raw "$ref" | jq -r --arg a "${platform#linux/}" \
       '.manifests[]? | select(.platform.os=="linux" and .platform.architecture==$a) | .digest' | head -1)
  src="$ref"; [ -n "$pd" ] && src="$repo@$pd"
  docker pull --platform "$platform" "$src"
  docker tag "$src" "$local"
  echo "ref $ref platform $platform manifest ${pd:-single-manifest}" > "$out/image.txt"
fi
docker image inspect "$local" --format '{{.Os}}/{{.Architecture}} id={{.Id}}' | tee -a "$out/image.txt"
tar="$RUNNER_TEMP/img.tar"
docker save -o "$tar" "$local"

trivy image --quiet --cache-dir "${TRIVY_CACHE:-$HOME/.cache/trivy}" --skip-db-update \
  --scanners vuln --pkg-types os,library --format json -o "$out/trivy.json" --input "$tar"
grype "docker-archive:$tar" -o json --file "$out/grype.json" -q
syft "docker-archive:$tar" -o "syft-json=$out/syft.json" -o "cyclonedx-json=$out/sbom.cdx.json" -q
rc=0; osv-scanner scan image --archive --format json --output "$out/osv.json" "$tar" || rc=$?
echo "osv-scanner exit $rc" >> "$out/image.txt"
[ -s "$out/osv.json" ] || { echo "osv-scanner produced no output (exit $rc)"; exit 1; }
rm -f "$tar"

# NeuVector standalone scanner (SUSE, own vulnerability DB baked into the image):
# the independent third scanner for RHEL content, where OSV-Scanner mis-matches
# streams. Scans the local image through the docker socket. Non-fatal.
mkdir -p "$out/nv"
docker pull -q neuvector/scanner:6 >/dev/null
docker image inspect neuvector/scanner:6 --format 'neuvector/scanner:6 {{.Id}}' >> "$out/image.txt"
repo="${local%:*}"; tag="${local##*:}"
docker run --rm -e SCANNER_REPOSITORY="$repo" -e SCANNER_TAG="$tag" -e SCANNER_ON_DEMAND=true \
  -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD/$out/nv:/var/neuvector" neuvector/scanner:6 \
  > "$out/nv/stdout.txt" 2>&1 || echo "neuvector exit $?" >> "$out/image.txt"
if [ -s "$out/nv/scan_result.json" ]; then cp "$out/nv/scan_result.json" "$out/neuvector.json"; else tail -20 "$out/nv/stdout.txt"; fi
