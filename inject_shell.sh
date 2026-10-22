#!/usr/bin/env bash

read -rp "Insert PID: " PID

if [[ -z "$PID" || ! "$PID" =~ ^[0-9]+$ ]]; then
    echo "Invalid PID"
    exit 1
fi
echo "./bin/injector --shellcode --test-output ./bin/payload.bin $PID"
./bin/injector --shellcode --test-output ./bin/payload.bin "$PID"