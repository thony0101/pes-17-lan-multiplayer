# KPS relay — how to run

Runtime: Python 3.8+, standard library only. Files needed: kps_relay.py kps_lltcp.py kps_decode.py
kps_secure.py kps_keys.py capture_test.py rc4.py real_key_emulated.txt

    python3 kps_relay.py --port 10010              # serve
    python3 kps_relay.py --port 10010 --verbose --trace   # log every decoded datagram
    python3 kps_relay.py --replay-captures         # 36/36 real KX captures
    python3 kps_decode.py <hex plaintext>          # decode a logged datagram

Tests (need unicorn + PES2017.exe; see run_all.sh):  PY=<venv python> ./run_all.sh
