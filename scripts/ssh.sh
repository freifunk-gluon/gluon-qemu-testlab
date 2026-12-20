#!/bin/sh

script=$(basename "$0")

if ! echo "$script" | grep node > /dev/null; then
	echo Do not call this script directly. Use the symlinks in \$PROJECT_DIR/ssh/.
	exit 1
fi

node_id=$(echo "$script" | sed 's_^node__' | sed 's_.sh__')
slot=${PYNET_SLOT:-0}
port=$((22000 + slot * 200 + 100 + node_id))

ssh -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -i "$(dirname "$0")/../ssh/id_ed25519.key" root@localhost -p "$port"
