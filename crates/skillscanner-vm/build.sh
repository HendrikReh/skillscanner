#!/bin/sh
# Builds the program that starts virtual machines, and signs it. macOS lets only signed programs
# with this entitlement do that. The signature is made on this Mac and needs no Apple account.
#
#   sh crates/skillscanner-vm/build.sh            puts it where `cargo install` puts programs
#   sh crates/skillscanner-vm/build.sh FOLDER     puts it into another folder, beside the program that uses it
set -eu
cd "$(dirname "$0")/../.."
folder=${1:-${CARGO_INSTALL_ROOT:-${CARGO_HOME:-$HOME/.cargo}}/bin}
[ -d "$folder" ] || { echo "There is no folder $folder." >&2; exit 1; }
folder=$(cd "$folder" && pwd)
target=$(cargo metadata --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
cargo build --release --locked -p skillscanner-vm
part="$folder/.skillscanner-vm.part"
trap 'rm -f "$part"' EXIT
cp "$target/release/skillscanner-vm" "$part"
codesign --sign - --force --options runtime --entitlements crates/skillscanner-vm/vm.entitlements "$part"
# A new file, because macOS remembers the signature of the old one.
mv -f "$part" "$folder/skillscanner-vm"
echo "Installed $folder/skillscanner-vm"
