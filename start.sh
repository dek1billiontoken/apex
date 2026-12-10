#!/bin/sh
# APEX / ARTEX supervisor start script (Linux / macOS / Docker ENTRYPOINT)
#
# Usage:
#   ./start.sh                       run in the foreground (Ctrl-C to stop)
#   nohup ./start.sh >apex.log 2>&1 &   run persistently in the background
#   ./start.sh -addr :9000           extra arguments are passed through to apex as-is
#
# It does exactly one thing: run apex (or artex) and, once the process exits, decide by exit code whether to relaunch it.
#
#   0      user stopped normally  -> exit the loop
#   other  crash                  -> rerun after backoff (1->2->4... up to 60 seconds)
set -u

cd "$(dirname "$0")" || exit 1

if [ -x ./apex ]; then
	BIN=./apex
elif [ -x ./artex ]; then
	BIN=./artex
else
	echo "[artex] executable ./apex or ./artex not found" >&2
	exit 1
fi

MAX_DELAY=60

child=0
stopping=0

# Forward stop signals to the child process.
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}
trap forward INT TERM

delay=1
while :; do
	if [ "$stopping" -eq 1 ]; then
		echo "[artex] stopped"
		exit 0
	fi

	"$BIN" "$@" &
	child=$!

	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[artex] stopped"
		exit 0
	fi

	case "$code" in
		0)
			echo "[artex] exited normally"
			exit 0
			;;
		*)
			echo "[artex] abnormal exit (code=$code), restarting in ${delay}s" >&2
			sleep "$delay" &
			child=$!
			wait "$child"
			child=0
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
