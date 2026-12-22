#!/bin/sh
# Runs Postfix in the foreground for supervisord.
#
# Unless it is PID 1, "postfix start-fg" keeps a shell in front of master, which
# runs in a session of its own: signals sent by supervisord, even to the whole
# process group, never reach master, which would keep running unsupervised.

postfix start-fg &
pid=$!

# Kill the shell first, for it not to start master once we looked for it
trap 'kill "$pid" 2>/dev/null; postfix stop; exit 0' TERM INT

wait "$pid"
