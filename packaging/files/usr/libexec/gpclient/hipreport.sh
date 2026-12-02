#!/bin/sh

# Wrapper for gpclient hip
# The log goes to the user's own runtime directory, which no one else can write.
LOGFILE="/run/user/$(id -u)/gpclient-hipreport.log"

LINUX_GPCLIENT_BIN="/usr/bin/gpclient"
ARM64_HOMEBREW_GPCLIENT_BIN="/opt/homebrew/bin/gpclient"
X86_64_HOMEBREW_GPCLIENT_BIN="/usr/local/bin/gpclient"
GPCLIENT_BIN=""

if [ -x "$LINUX_GPCLIENT_BIN" ]; then
    GPCLIENT_BIN="$LINUX_GPCLIENT_BIN"
elif [ -x "$ARM64_HOMEBREW_GPCLIENT_BIN" ]; then
    GPCLIENT_BIN="$ARM64_HOMEBREW_GPCLIENT_BIN"
elif [ -x "$X86_64_HOMEBREW_GPCLIENT_BIN" ]; then
    GPCLIENT_BIN="$X86_64_HOMEBREW_GPCLIENT_BIN"
else
    echo "Error: gpclient binary not found." > "$LOGFILE"
    exit 1
fi

# Redirect the output to a file for debugging then output to stdout. Without a
# writable log the report still runs, logging nowhere.
HIP_REPORT_OUTPUT=$(
    command exec 2> "$LOGFILE" || exec 2> /dev/null
    exec "$GPCLIENT_BIN" hip -vv "$@"
)

echo "$HIP_REPORT_OUTPUT"
