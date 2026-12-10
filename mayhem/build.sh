#!/usr/bin/env bash
# mayhem/build.sh — builds the AWS IoT Device SDK fuzz harnesses (libFuzzer + standalone) and the
# known-answer selftest. The SDK's libraries are git submodules; the Dockerfile fetches each at the
# commit the superproject pins into /opt/toolchains/deps/<name>-<sha12>/src, and this script copies
# any submodule the checkout lacks into its path under /mayhem (offline), so the library sources the
# fuzzers compile — and a patch would edit — live in the source tree.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
: "${AWS_SDK_DEPS:=/opt/toolchains/deps}"
cd "$SRC"

# --- 1) materialize the pinned submodules (idempotent, no network) -------------------------
populate() { # <submodule path> <dep dir name> <file that proves it is populated>
  local path="$1" dep="$AWS_SDK_DEPS/$2/src" probe="$3"
  if [ ! -f "$path/$probe" ]; then
    [ -d "$dep" ] || { echo "missing $dep (and $path is empty)" >&2; exit 1; }
    mkdir -p "$path"
    cp -a "$dep/." "$path/"
    rm -rf "$path/.git"
  fi
}
populate libraries/standard/coreMQTT                                coreMQTT-86a5750bb31e     source/core_mqtt.c
populate libraries/standard/coreHTTP                                coreHTTP-12adee81ddef     source/core_http_client.c
populate libraries/standard/coreHTTP/source/dependency/3rdparty/llhttp llhttp-0d2b990bbb70   src/llhttp.c
populate libraries/standard/coreJSON                                coreJSON-e3b7663f6392     source/core_json.c
populate libraries/aws/device-shadow-for-aws-iot-embedded-sdk       shadow-268a5a276d3c       source/shadow.c
populate libraries/aws/jobs-for-aws-iot-embedded-sdk                jobs-3ce91f564276         source/jobs.c
populate libraries/aws/device-defender-for-aws-iot-embedded-sdk     defender-7059e199149a     source/defender.c
populate libraries/aws/fleet-provisioning-for-aws-iot-embedded-sdk  fleetprov-a97d53af335f    source/fleet_provisioning.c
populate libraries/aws/sigv4-for-aws-iot-embedded-sdk               sigv4-68e0364a883f        source/sigv4.c
populate libraries/3rdparty/tinycbor                                tinycbor-d393c16f3eb3     src/cborparser.c

L=libraries
MQTT=$L/standard/coreMQTT/source
HTTP=$L/standard/coreHTTP/source
LLHTTP=$HTTP/dependency/3rdparty/llhttp
JSON=$L/standard/coreJSON/source
SHADOW=$L/aws/device-shadow-for-aws-iot-embedded-sdk/source
JOBS=$L/aws/jobs-for-aws-iot-embedded-sdk/source
DEF=$L/aws/device-defender-for-aws-iot-embedded-sdk/source
FLEET=$L/aws/fleet-provisioning-for-aws-iot-embedded-sdk/source
SIGV4=$L/aws/sigv4-for-aws-iot-embedded-sdk/source
CBOR=$L/3rdparty/tinycbor/src
FPDEMO=demos/fleet_provisioning/fleet_provisioning_with_csr
H=mayhem/harnesses

DEFS="-DMQTT_DO_NOT_USE_CUSTOM_CONFIG -DHTTP_DO_NOT_USE_CUSTOM_CONFIG -DSHADOW_DO_NOT_USE_CUSTOM_CONFIG \
 -DDEFENDER_DO_NOT_USE_CUSTOM_CONFIG -DFLEET_PROVISIONING_DO_NOT_USE_CUSTOM_CONFIG -DSIGV4_DO_NOT_USE_CUSTOM_CONFIG \
 -DJOBS_DO_NOT_USE_CUSTOM_CONFIG"
SRC_MQTT="$MQTT/core_mqtt.c $MQTT/core_mqtt_serializer.c $MQTT/core_mqtt_state.c"
INC_MQTT="-I$MQTT/include -I$MQTT/interface"
SRC_HTTP="$HTTP/core_http_client.c $LLHTTP/src/api.c $LLHTTP/src/http.c $LLHTTP/src/llhttp.c"
INC_HTTP="-I$HTTP/include -I$HTTP/interface -I$LLHTTP/include"
SRC_JSON="$JSON/core_json.c"; INC_JSON="-I$JSON/include"
SRC_JOBS="$JOBS/jobs.c $JOBS/otaJobParser/job_parser.c $JOBS/otaJobParser/ota_job_handler.c"
INC_JOBS="-I$JOBS/include -I$JOBS/otaJobParser/include"
SRC_SIGV4="$SIGV4/sigv4.c $SIGV4/sigv4_quicksort.c $H/sha256.c"; INC_SIGV4="-I$SIGV4/include -I$H"
SRC_CBOR="$CBOR/cborparser.c $CBOR/cborparser_dup_string.c $CBOR/cborencoder.c \
 $CBOR/cborencoder_close_container_checked.c $CBOR/cborerrorstrings.c $CBOR/cborpretty.c $CBOR/cborpretty_stdio.c"
SRC_FP="$FPDEMO/fleet_provisioning_serializer.c $FLEET/fleet_provisioning.c"
INC_FP="-I$FPDEMO -Idemos/logging-stack -I$CBOR -I$FLEET/include $INC_MQTT"

OBJ="$SRC/mayhem/build"   # gitignored (mayhem/.gitignore)
mkdir -p "$OBJ/tinycbor" "$OBJ/tinycbor-fuzz"
# Third-party tinycbor (bundled submodule) does `NULL + 0` when only measuring a string
# (cborparser.c iterate_string_chunks with buffer == NULL), which UBSan's pointer-overflow check
# reports on every valid response. Relax ONLY that check, ONLY on tinycbor's own files; ASan and
# the rest of UBSan stay on and halting.
for f in $SRC_CBOR; do
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -fno-sanitize=pointer-overflow -I$CBOR -c "$f" -o "$OBJ/tinycbor/$(basename "${f%.c}").o"
  # same, plus libFuzzer's coverage instrumentation, for the fuzzer link
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS ${LIB_FUZZING_ENGINE/%fuzzer/fuzzer-no-link} -fno-sanitize=pointer-overflow -I$CBOR -c "$f" -o "$OBJ/tinycbor-fuzz/$(basename "${f%.c}").o"
done

# target name -> sources / includes (harness first)
declare -A T_SRC T_INC
T_SRC[mqtt_process_loop_fuzzer]="$H/mqtt_process_loop_fuzzer.c $SRC_MQTT";       T_INC[mqtt_process_loop_fuzzer]="$INC_MQTT"
T_SRC[mqtt_match_topic_fuzzer]="$H/mqtt_match_topic_fuzzer.c $SRC_MQTT";         T_INC[mqtt_match_topic_fuzzer]="$INC_MQTT"
T_SRC[http_response_fuzzer]="$H/http_response_fuzzer.c $SRC_HTTP";               T_INC[http_response_fuzzer]="$INC_HTTP"
T_SRC[json_search_fuzzer]="$H/json_search_fuzzer.c $SRC_JSON";                   T_INC[json_search_fuzzer]="$INC_JSON"
T_SRC[validate_fuzzer]="$L/standard/coreJSON/.clusterfuzzlite/validate_fuzzer.c $SRC_JSON"; T_INC[validate_fuzzer]="$INC_JSON"
T_SRC[ota_job_parser_fuzzer]="$H/ota_job_parser_fuzzer.c $SRC_JOBS $SRC_JSON";   T_INC[ota_job_parser_fuzzer]="$INC_JOBS $INC_JSON"
T_SRC[jobs_message_fuzzer]="$H/jobs_message_fuzzer.c $SRC_JOBS $SRC_JSON";       T_INC[jobs_message_fuzzer]="$INC_JOBS $INC_JSON"
T_SRC[shadow_topic_fuzzer]="$H/shadow_topic_fuzzer.c $SHADOW/shadow.c";          T_INC[shadow_topic_fuzzer]="-I$SHADOW/include"
T_SRC[topic_match_fuzzer]="$H/topic_match_fuzzer.c $DEF/defender.c $FLEET/fleet_provisioning.c"; T_INC[topic_match_fuzzer]="-I$DEF/include -I$FLEET/include"
T_SRC[sigv4_fuzzer]="$H/sigv4_fuzzer.c $SRC_SIGV4";                              T_INC[sigv4_fuzzer]="$INC_SIGV4"
T_SRC[fleet_provisioning_cbor_fuzzer]="$H/fleet_provisioning_cbor_fuzzer.c $SRC_FP @CBOROBJ@"; T_INC[fleet_provisioning_cbor_fuzzer]="$INC_FP -DLIBRARY_LOG_LEVEL=LOG_NONE"

# --- 2) sanitized fuzzers + standalone reproducers -----------------------------------------
# shellcheck disable=SC2086
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o "$OBJ/lsan_off.o"
# shellcheck disable=SC2086
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"
build_one() {
  local t="$1" fz st
  fz=${T_SRC[$t]//@CBOROBJ@/$OBJ/tinycbor-fuzz/*.o}
  st=${T_SRC[$t]//@CBOROBJ@/$OBJ/tinycbor/*.o}
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE $DEFS ${T_INC[$t]} $fz "$OBJ/lsan_off.o" -o "$SRC/$t"
  # shellcheck disable=SC2086
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $DEFS ${T_INC[$t]} $st "$OBJ/lsan_off.o" "$OBJ/standalone_main.o" -o "$SRC/$t-standalone"
}
export -f build_one
pids=()
for t in "${!T_SRC[@]}"; do
  build_one "$t" & pids+=($!)
  if [ "${#pids[@]}" -ge "$MAYHEM_JOBS" ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
done
for p in "${pids[@]}"; do wait "$p"; done

# --- 3) functional selftest, normal flags --------------------------------------------------
# shellcheck disable=SC2086
$CC -O1 $COVERAGE_FLAGS $DEFS $INC_MQTT $INC_HTTP $INC_JSON $INC_JOBS $INC_SIGV4 -I$SHADOW/include \
  -I$DEF/include $INC_FP mayhem/tests/sdk_selftest.c \
  $SRC_MQTT $SRC_HTTP $SRC_JSON $SRC_JOBS $SRC_SIGV4 $SHADOW/shadow.c $DEF/defender.c $SRC_FP $SRC_CBOR \
  -o "$OBJ/sdk_selftest"
echo "build.sh: built ${#T_SRC[@]} fuzz targets + selftest"
