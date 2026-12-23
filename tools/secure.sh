#!/usr/bin/env bash
# Security features: see "Security features" in README.md.
set -euo pipefail
cd "$(dirname "$0")/.."

PORT=${PORT:-/dev/ttyACM0}
KEYS=secure_keys
BUILD=build_secure

usage() {
  cat <<TEXT
Usage: [PORT=/dev/ttyACM0] tools/secure.sh COMMAND

  keys       create your keys in $KEYS/
  build      build and sign the secured firmware
  burn-keys  PERMANENT: write your keys to the chip
  install    PERMANENT: erase the board, install, and turn security on
  update     flash a new signed version on a secured board
  monitor    open the console
TEXT
  exit 1
}

die() {
  echo "$*" >&2
  exit 1
}

confirm() {
  local answer
  echo "$1"
  read -rp "Type PERMANENT to go on: " answer
  [[ $answer == PERMANENT ]] || die "Nothing changed"
}

idf() { idf.py -B "$BUILD" -D SDKCONFIG="$BUILD/sdkconfig" \
  -D "SDKCONFIG_DEFAULTS=sdkconfig.defaults;sdkconfig.secure" "$@"; }

need_keys() { [[ -f $KEYS/sign1.pem ]] || die "Run 'tools/secure.sh keys' first"; }

command -v idf.py >/dev/null || die "Load ESP-IDF first: . \$IDF_PATH/export.sh"

case ${1:-} in
keys)
  [[ ! -e $KEYS ]] || die "$KEYS/ already exists, nothing changed"
  umask 077
  mkdir "$KEYS"
  espsecure generate-flash-encryption-key "$KEYS/flash.bin"
  for n in 1 2; do
    espsecure generate-signing-key --version 2 --scheme rsa3072 "$KEYS/sign$n.pem"
    espsecure digest-sbv2-public-key --keyfile "$KEYS/sign$n.pem" --output "$KEYS/digest$n.bin"
  done
  echo "Done. Back up $KEYS/ offline now."
  ;;
build)
  need_keys
  rm -f "$BUILD/sdkconfig" # always start from the settings in the project
  idf build
  ;;
burn-keys)
  need_keys
  confirm "This writes your keys to the chip on $PORT. It cannot be undone."
  espefuse --chip esp32s3 --port "$PORT" burn-key \
    BLOCK_KEY0 "$KEYS/flash.bin" XTS_AES_128_KEY \
    BLOCK_KEY1 "$KEYS/digest1.bin" SECURE_BOOT_DIGEST0 \
    BLOCK_KEY2 "$KEYS/digest2.bin" SECURE_BOOT_DIGEST1
  ;;
install)
  [[ -f $BUILD/fido.bin ]] || die "Run 'tools/secure.sh build' first"
  # Without your keys the chip would burn a random one that nobody knows
  fuses=$(espefuse --chip esp32s3 --port "$PORT" summary)
  for purpose in XTS_AES_128_KEY SECURE_BOOT_DIGEST0 SECURE_BOOT_DIGEST1; do
    [[ $fuses == *"= $purpose "* ]] || die "$purpose is not in the chip. Run 'tools/secure.sh burn-keys' first"
  done
  confirm "This erases the board on $PORT and turns security on at its first start. It cannot be undone."
  idf -p "$PORT" erase-flash flash
  echo "Replug the key and leave it connected until its screen turns on."
  ;;
update)
  need_keys
  idf -p "$PORT" encrypted-app-flash
  ;;
monitor)
  idf -p "$PORT" monitor --no-reset
  ;;
*) usage ;;
esac
