#!/usr/bin/env bash

read -rp "Insert PID: " PID

if [[ -z "$PID" || ! "$PID" =~ ^[0-9]+$ ]]; then
    echo "Invalid PID"
    exit 1
fi

./bin/injector --shared-object ./bin/sharedObject.so "$PID"