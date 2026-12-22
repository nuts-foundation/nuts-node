#!/usr/bin/env bash

# waitFor calls a function until it succeeds, and exits with the Docker logs if that takes too long.
# Args:    description, timeout in seconds, function to call with its arguments
function waitFor {
  local description=$1
  local timeout=$2
  local deadline=$((SECONDS + timeout))
  printf "Waiting for %s" "$description"
  until "${@:3}"; do
    if [ $SECONDS -ge $deadline ]; then
      echo ""
      echo "FAILED: timeout after $timeout seconds, waiting for $description" 1>&2
      exitWithDockerLogs 1
    fi
    printf "."
    sleep 0.2
  done
  echo ""
}

# hasTXCount checks whether a node has exactly the given number of transactions
# Args:    diagnostics URL, number of transactions
function hasTXCount {
  curl -s "$1" | grep -qE "transaction_count: $2$"
}

# waitForTXCount waits for a Nuts node to contain a number of transactions
# Args:    service name, diagnostics URL, number of transactions, timeout in seconds
function waitForTXCount {
  waitFor "service '$1' to contain $3 transactions" "$4" hasTXCount "$2" "$3"
}

# hasDiagnostic checks whether a Nuts node's diagnostics contain the given value for a key
# Args:    service name, key to check, expected value
function hasDiagnostic {
  docker compose exec -T "$1" nuts status | grep -qE "${2}: ${3}[[:space:]]*$"
}

# waitForDiagnostic waits for a Nuts node's diagnostic to display a certain value for a given key
# Args:    service name, key to check, expected value
function waitForDiagnostic {
  waitFor "service '$1' diagnostic ($2: $3)" 10 hasDiagnostic "$1" "$2" "$3"
}

# countLogMessages returns how many times a container logged a message
# Args:    container name, message
function countLogMessages {
  docker logs "$1" 2>&1 | grep -c "$2"
}

# hasLogMessages checks whether a container logged a message at least the given number of times
# Args:    container name, message, number of times
function hasLogMessages {
  [ "$(countLogMessages "$1" "$2")" -ge "$3" ]
}

# exitWithDockerLogs prints the logs of the containers and exits with a specified exit code
# Args:   exit code; docker compose file to use for the logs (default: docker-compose.yml)
function exitWithDockerLogs {
  EXIT_CODE=$1
  COMPOSE_FILE="${2:-docker-compose.yml}"
  docker compose -f $COMPOSE_FILE logs
  docker compose -f $COMPOSE_FILE stop
  exit $EXIT_CODE
}

# waitForKeyPress waits for the enter key to be pressed
function waitForKeyPress() {
  read -p "Press enter to continue"
}

# setupNode creates a node's DID document and registers its NutsComm endpoint.
# Args:     node HTTP address, node gRPC address
# Returns:  the created DID
function setupNode() {
  local did=$(printf '{
    "selfControl": true,
    "keyAgreement": true,
    "assertionMethod": true,
    "capabilityInvocation": true
  }' | curl -s -X POST "$1/internal/vdr/v1/did" -H "Content-Type: application/json" --data-binary @- | jq -r ".id")

  printf '{
    "type": "NutsComm",
    "endpoint": "grpc://%s"
  }' "$2" | curl -s -X POST "$1/internal/didman/v1/did/$did/endpoint" -H "Content-Type: application/json" --data-binary @- > /dev/null

  echo "$did"
}

# hasDiagnosticsLine checks whether a line on a node's diagnostics page ends with the given string
# Args: node HTTP address, string to find
function hasDiagnosticsLine() {
  curl -s "$1/status/diagnostics" | grep -q "${2}$"
}

# assertDiagnostic waits for a certain string to appear on a node's diagnostics page.
# It waits because a node applies credentials and revocations asynchronously.
# Args: node HTTP address, string to assert
function assertDiagnostic() {
  waitFor "diagnostics of $1 to contain '$2'" 10 hasDiagnosticsLine "$1" "$2"
}

# readDiagnostic reads a specific value from the node's diagnostics page.
# Args: node HTTP address, key to read
function readDiagnostic() {
  # Given 'uptime'; read diagnostics, find line with 'uptime: ' and remove key + colon, print with stripped spaces
  local result=$(curl -s "$1/status/diagnostics" | grep "${2}:" | sed -e "s/$2://")
  if [[ $OSTYPE == 'darwin'* ]]; then
    # builtin sh on mac does not accept -n option, just prints it instead
    echo "${result//[[:space:]]/}"
  else
    echo -n "${result//[[:space:]]/}"
  fi
}

# createAuthCredential issues a NutsAuthorizationCredential
# Args:     issuing node HTTP address, issuer DID, subject DID
# Returns:  the VC ID
function createAuthCredential() {
  printf '{
    "type": "NutsAuthorizationCredential",
    "issuer": "%s",
    "credentialSubject": {
      "id": "%s",
      "resources": [],
      "purposeOfUse": "example",
      "subject": "urn:oid:2.16.840.1.113883.2.4.6.3:123456780"
    },
   "visibility": "private"
  }' "$2" "$3" | curl -s -X POST "$1/internal/vcr/v2/issuer/vc" -H "Content-Type: application/json" --data-binary @- | jq ".id" | sed "s/\"//g"
}

# registerStringService registers a service on a DID document, with a string as serviceEndpoint
# Args:   issuing node HTTP address, DID, service type, service endpoint
function registerStringService() {
    printf '{
      "type": "%s",
      "endpoint": "%s"
    }' "$3" "$4" | curl -s -X POST "$1/internal/didman/v1/did/$2/endpoint" -H "Content-Type: application/json" --data-binary @- > /dev/null
}

# readCredential resolves a VC
# Args:     node HTTP address, VC ID
# Returns:  the VC as JSON
function readCredential() {
  curl -s "$1/internal/vcr/v2/vc/${2//#/%23}"
}

# revokeCredential revokes a VC
# Args: node HTTP address, VC ID
function revokeCredential() {
  curl -s -X DELETE "$1/internal/vcr/v2/issuer/vc/${2//#/%23}"
}

# runOnAlpine runs the given command on a Alpine docker image
# Args: Docker volume mount (hostPath:dockerPath), remaining args are the command to run
function runOnAlpine() {
  # Say you have a folder './data/' that is used by the Nuts node, and you want to delete its contents.
  # Running 'rm -rf ./data/*' from the run-test.sh script will fail with permission issues.
  # This is due to github actions file permission issues explained in https://github.com/actions/runner/issues/691
  #
  # You can successfully delete the entire folder using:
  # runOnAlpine "$(pwd):/host/" rm -rf /host/data
  docker run --rm -v "$1" alpine "${@:2}"
}

# finds a node DID in the nuts.yaml on the provided path
function findNodeDID() {
  egrep -o 'nodedid:.*' $1 | awk '{print $2}'
}

# remove any node DID from the nuts.yaml on the provided path
function removeNodeDID() {
  if [[ $OSTYPE == 'darwin'* ]]; then
    # sed works different on MacOS; see https://stackoverflow.com/questions/19456518
    sed -i '' -e '/nodedid: did:nuts:/d' $1
  else
    sed -i '/nodedid: did:nuts:/d' $1
  fi
}

# Function to URL-encode a string
urlencode() {
    local raw="$1"
    jq -nr --arg raw "$raw" '$raw|@uri'
}

# assertJaegerTrace verifies a trace exists with expected services and span patterns
# Retries while expectations are not met: each node exports spans in batches on its
# own schedule, so a trace may be visible in Jaeger before all services reported.
# Args: Jaeger URL, trace ID, expected services (space-separated), span patterns (space-separated)
function assertJaegerTrace() {
  local jaeger_url=$1
  local trace_id=$2
  local expected_services=$3
  local expected_patterns=$4

  local failure=""
  for attempt in {1..10}; do
    if [ "$attempt" -gt 1 ]; then
      sleep 1
    fi

    local response=$(curl -s -m 10 "$jaeger_url/api/traces/$trace_id")
    local trace_count=$(echo "$response" | jq '.data | length')

    if [ "$trace_count" -eq 0 ]; then
      failure="FAILED: Trace '$trace_id' not found"
      continue
    fi

    local actual_services=$(echo "$response" | jq -r '[.data[0].processes[].serviceName] | unique | sort | join(",")')
    local span_names=$(echo "$response" | jq -r '.data[0].spans[].operationName')

    # Check each expected service is present
    local missing_services=""
    for svc in $expected_services; do
      if ! echo "$actual_services" | grep -q "$svc"; then
        missing_services="$missing_services $svc"
      fi
    done
    if [ -n "$missing_services" ]; then
      failure="FAILED: Trace '$trace_id' missing service(s):$missing_services (found: $actual_services)"
      continue
    fi

    # Check each expected span pattern is present
    local missing=""
    for pattern in $expected_patterns; do
      if ! echo "$span_names" | grep -q "$pattern"; then
        missing="$missing $pattern"
      fi
    done
    if [ -n "$missing" ]; then
      failure="FAILED: Trace '$trace_id' missing spans:$missing (available: $(echo "$span_names" | sort -u | tr '\n' ','))"
      continue
    fi

    local span_count=$(echo "$response" | jq '.data[0].spans | length')
    echo "Verified trace '$trace_id': $span_count spans from $actual_services"
    return 0
  done

  echo "$failure after 10 attempts" 1>&2
  return 1
}
