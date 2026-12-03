#!/bin/bash
# Build "PES2017 LAN.exe" (Windows, one file) on Linux with Wine + Windows Python + PyInstaller.
#   lan_app/build.sh            stage + build  -> lan_app/dist/PES2017 LAN.exe
#   lan_app/build.sh stage      only stage the sources into lan_app/stage (for a Linux test run)
# Needs: WINPY = path to a Windows python.exe (3.12) with pyinstaller installed; wine on PATH;
#        the Rust relay built first (cargo build --release --target x86_64-pc-windows-gnullvm).
set -e
cd "$(dirname "$0")"
GAME=..            # python/ (server sources)
REPO=../..         # repo root (Rust crate)
ST=stage
rm -rf "$ST"; mkdir -p "$ST"
cp pes17_lan_app.py "$ST/"
cp "$GAME"/{pes17_gate_server.py,ncl_proto.py,bf_tables.py,pes17_schema.py,pes17_schema.json} "$REPO/src/dinput8.dll" "$ST/"
cp "$REPO"/target/x86_64-pc-windows-gnullvm/release/kps_relay.exe "$ST/"
cp "$GAME"/relay/{kps_relay.py,kps_lltcp.py,kps_decode.py,kps_secure.py,kps_keys.py,capture_test.py,rc4.py,real_key_emulated.txt} "$ST/"
# packaged lan.ini: host filled in by the app, quiet log
sed -e 's/^host = .*/host = 127.0.0.1/' -e 's/^verbose = 1/verbose = 0/' "$GAME/lan.ini" | sed 's/\r$//; s/$/\r/' > "$ST/lan.ini"
[ "$1" = stage ] && { echo "staged in lan_app/$ST"; exit 0; }

export WINEPREFIX="${WINEPREFIX:-$HOME/.wine-pybuild}" WINEDEBUG=-all
WINPY="${WINPY:?set WINPY to a Windows python.exe with pyinstaller}"
cd "$ST"
D=";"   # Windows --add-data separator
wine "$WINPY" -m PyInstaller --noconfirm --clean --onefile --console --uac-admin \
  --name "PES2017 LAN" --distpath ../dist --workpath ../work \
  --hidden-import pes17_gate_server --hidden-import kps_relay \
  --add-data "dinput8.dll${D}." --add-data "lan.ini${D}." \
  --add-data "pes17_schema.json${D}." --add-data "real_key_emulated.txt${D}." --add-binary "kps_relay.exe${D}." \
  pes17_lan_app.py
ls -la "../dist/PES2017 LAN.exe"
