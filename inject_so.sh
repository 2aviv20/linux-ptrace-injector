#!/usr/bin/env bash

read -rp "Insert PID: " PID

if [[ -z "$PID" || ! "$PID" =~ ^[0-9]+$ ]]; then
    echo "Invalid PID"
    exit 1
fi
echo "./bin/injector --shared-object --test-output ./bin/sharedObject.so $PID"
./bin/injector --shared-object --test-output ./bin/sharedObject.so "$PID"