#!/usr/bin/env bash
# Shared scanner tunnel for the Arm U ingress: workspace 127.0.0.1:18080 -> labtest 127.0.0.1:80
# Password is read from the gitignored ssh_vm.txt and passed via SSHPASS; never printed.
WS=/mnt/d/ADMIN/Documents/do_an_tot_nghiep
ip=192.168.153.141
user=labtest
pw=$(awk -v ip="$ip" 'BEGIN{found=0} /^ip:/{found=($2==ip)} found && /^pass:/{sub(/^pass:[ ]*/,""); print; exit}' "$WS/ssh_vm.txt")
[ -n "$pw" ] || { echo "NO_PASSWORD_FOUND_FOR $ip" >&2; exit 2; }
SSHPASS="$pw" exec sshpass -e ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o LogLevel=ERROR -o ExitOnForwardFailure=yes -N -L 18080:127.0.0.1:80 "$user@$ip"
