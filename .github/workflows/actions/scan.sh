#!/bin/bash

set -euo pipefail

IMAGE="$1"
REPORT_DIR="$2"
TRIVY_IMAGE="$3"

CRITICAL_THRESHOLD="$4"
HIGH_THRESHOLD="$5"
LOW_THRESHOLD="$6"

mkdir -p "${REPORT_DIR}"

echo "================================================="
echo "Scanning Image"
echo "================================================="
echo "Image      : ${IMAGE}"
echo "Report Dir : ${REPORT_DIR}"
echo "================================================="

####################################################
# JSON REPORT
####################################################

docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "${REPORT_DIR}:/reports" \
  -v "${GITHUB_WORKSPACE}/.trivy-cache:/root/.cache/trivy" \
  "${TRIVY_IMAGE}" image \
  --image-src docker \
  --scanners vuln \
  --pkg-types os,library \
  --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
  --format json \
  --output /reports/trivy-results.json \
  "${IMAGE}"

test -s "${REPORT_DIR}/trivy-results.json"

####################################################
# VALIDATE JSON
####################################################

python3 -m json.tool \
  "${REPORT_DIR}/trivy-results.json" > /dev/null

####################################################
# FULL REPORT
####################################################

docker run --rm \
  -v "${REPORT_DIR}:/reports" \
  "${TRIVY_IMAGE}" convert \
  --format table \
  --output /reports/trivy-all-results.txt \
  /reports/trivy-results.json

####################################################
# HIGH + CRITICAL REPORT
####################################################

docker run --rm \
  -v "${REPORT_DIR}:/reports" \
  "${TRIVY_IMAGE}" convert \
  --severity HIGH,CRITICAL \
  --format table \
  --output /reports/trivy-high-critical.txt \
  /reports/trivy-results.json

####################################################
# HTML REPORT
####################################################

docker run --rm \
  -v "${REPORT_DIR}:/reports" \
  -v "${GITHUB_WORKSPACE}/templates:/templates" \
  "${TRIVY_IMAGE}" convert \
  --format template \
  --template "@/templates/html.tpl" \
  --output /reports/trivy-report.html \
  /reports/trivy-results.json

####################################################
# COUNT VULNERABILITIES
####################################################

CRITICAL_COUNT=$(jq '
[
  .Results[]?
  | .Vulnerabilities[]?
  | select(.Severity=="CRITICAL")
] | length
' "${REPORT_DIR}/trivy-results.json")

HIGH_COUNT=$(jq '
[
  .Results[]?
  | .Vulnerabilities[]?
  | select(.Severity=="HIGH")
] | length
' "${REPORT_DIR}/trivy-results.json")

LOW_COUNT=$(jq '
[
  .Results[]?
  | .Vulnerabilities[]?
  | select(.Severity=="LOW")
] | length
' "${REPORT_DIR}/trivy-results.json")

echo ""
echo "======================================"
echo "Vulnerability Summary"
echo "======================================"
echo "Critical : ${CRITICAL_COUNT}"
echo "High     : ${HIGH_COUNT}"
echo "Low      : ${LOW_COUNT}"
echo ""

FAILED=0

####################################################
# CUSTOM SECURITY GATES
####################################################

if [ "${CRITICAL_COUNT}" -gt "${CRITICAL_THRESHOLD}" ]; then
  echo "::error::Critical threshold exceeded (${CRITICAL_COUNT} > ${CRITICAL_THRESHOLD})"
  FAILED=1
fi

if [ "${HIGH_COUNT}" -gt "${HIGH_THRESHOLD}" ]; then
  echo "::error::High threshold exceeded (${HIGH_COUNT} > ${HIGH_THRESHOLD})"
  FAILED=1
fi

if [ "${LOW_COUNT}" -gt "${LOW_THRESHOLD}" ]; then
  echo "::error::Low threshold exceeded (${LOW_COUNT} > ${LOW_THRESHOLD})"
  FAILED=1
fi

echo ""
echo "Generated Files:"
ls -lh "${REPORT_DIR}"
echo ""

if [ "${FAILED}" -eq 1 ]; then
  exit 1
fi

echo "Security thresholds satisfied."