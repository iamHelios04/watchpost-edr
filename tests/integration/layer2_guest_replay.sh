#!/usr/bin/env bash
# Authorized synthetic LAN run. Invoke as the regular development account.
set -euo pipefail
if (( $# != 3 )); then
    echo 'Usage: bash tests/integration/layer2_guest_replay.sh SERVER_IPV4 GUEST_IPV4 GUEST_USER' >&2
    exit 2
fi
server=$1 guest=$2 guest_user=$3
python3 - "$server" "$guest" "$guest_user" <<'PY'
from ipaddress import IPv4Address, IPv4Network
import re, sys
nets = [IPv4Network(s) for s in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]]
assert all(any(IPv4Address(ip) in net for net in nets) for ip in sys.argv[1:3])
assert re.fullmatch(r"[a-z_][a-z0-9_-]*", sys.argv[3])
PY
ssh_guest=(ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes -o UpdateHostKeys=no "$guest_user@$guest")
umask 077
local_dir=$(mktemp -d)
remote_dir=
valid_remote=0
receiver_pid=
cleanup() {
    if [[ -n $receiver_pid ]]; then
        kill "$receiver_pid" 2>/dev/null || true
        wait "$receiver_pid" 2>/dev/null || true
    fi
    local cleanup_error=0
    if (( valid_remote )); then
        "${ssh_guest[@]}" "rm -r -- '$remote_dir'" || cleanup_error=1
    fi
    rm -r -- "$local_dir"
    if (( cleanup_error )); then
        echo 'Guest fixture cleanup failed' >&2
        return 1
    fi
}
trap 'result=$?; cleanup || result=1; exit "$result"' EXIT
remote_dir=$("${ssh_guest[@]}" 'umask 077; mktemp -d /tmp/watchpost-layer2.XXXXXXXX')
[[ $remote_dir =~ ^/tmp/watchpost-layer2\.[A-Za-z0-9]+$ ]]
valid_remote=1
endpoint=dbb7d79b-bc66-4594-8478-200ea25fac09
tenant=11111111-1111-4111-8111-111111111111
other_tenant=22222222-2222-4222-8222-222222222222
other_endpoint=33333333-3333-4333-8333-333333333333
event_id=c47bfb2e-83dc-4770-822e-0bec5354f702
mkdir -p "$local_dir/send" "$local_dir/state/$tenant/$endpoint"
mkdir -p "$local_dir/state/$other_tenant/$other_endpoint"
chmod 700 "$local_dir/state/$tenant/$endpoint" "$local_dir/state/$other_tenant/$other_endpoint"
record="$local_dir/state/$tenant/$endpoint/$endpoint-$event_id"
cp build/helios-labspool "$local_dir/send/labspool"
cp schema/events/testdata/compat/additive-exec.ndjson "$local_dir/send/event"
sed "s/$endpoint/$other_endpoint/g" "$local_dir/send/event" >"$local_dir/send/foreign-event"
openssl rand -out "$local_dir/receiver.key" 32
openssl rand -out "$local_dir/send/spool.key" 32
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj /CN=watchpost-synthetic-server -addext "subjectAltName=IP:$server" \
    -keyout "$local_dir/server.key" -out "$local_dir/send/server.pem" 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj /CN=watchpost-synthetic-client -addext extendedKeyUsage=clientAuth \
    -keyout "$local_dir/send/client.key" -out "$local_dir/send/client.pem" 2>/dev/null
fingerprint() { openssl x509 -in "$1" -outform DER | sha256sum | cut -d' ' -f1; }
server_pin=$(fingerprint "$local_dir/send/server.pem")
client_pin=$(fingerprint "$local_dir/send/client.pem")
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj /CN=watchpost-synthetic-other-client -addext extendedKeyUsage=clientAuth \
    -keyout "$local_dir/other.key" -out "$local_dir/other.pem" 2>/dev/null
other_pin=$(fingerprint "$local_dir/other.pem")
cat "$local_dir/send/client.pem" "$local_dir/other.pem" >"$local_dir/client-roots.pem"
printf '[{"tenant_id":"%s","endpoint_id":"%s","source_ip":"%s","client_sha256":["%s"]},{"tenant_id":"%s","endpoint_id":"%s","source_ip":"%s","client_sha256":["%s"]}]\n' \
    "$tenant" "$endpoint" "$guest" "$client_pin" "$other_tenant" "$other_endpoint" "$guest" "$other_pin" >"$local_dir/registry.json"
(cd "$local_dir/send" && sha256sum ./* >"$local_dir/manifest")
mv "$local_dir/manifest" "$local_dir/send/manifest"
tar -C "$local_dir/send" -cf - . | "${ssh_guest[@]}" "umask 077; cd '$remote_dir' && tar -xf - && sha256sum -c manifest && mkdir -m 700 queue foreign-queue"
port=$(python3 - "$server" <<'PY'
import socket, sys
with socket.socket() as s:
    s.bind((sys.argv[1], 0))
    print(s.getsockname()[1])
PY
)
target="https://$server:$port/events"
remote_run() {
    "${ssh_guest[@]}" bash -s -- "$remote_dir" "$target" "$server_pin" "$1" <<'REMOTE'
set -euo pipefail
cd "$1"
target=$2 pin=$3 operation=$4
queue_dir=queue
queue() { ./labspool -directory "$queue_dir" -key-fd 3 "$@" 3< <(cat spool.key); }
send() { queue -target "$target" -private-receiver-sha256 "$1" -tls-cert client.pem -tls-key client.key -tls-ca server.pem send; }
case $operation in
    enqueue) queue put <event ;;
    outage) if send "$pin"; then exit 1; fi; queue replay | cmp event - ;;
    wrong-pin) if send "$(printf '%064d' 0)"; then exit 1; fi; queue replay | cmp event - ;;
    foreign) queue_dir=foreign-queue; queue put <foreign-event; if send "$pin"; then exit 1; fi; queue replay | cmp foreign-event - ;;
    deliver) send "$pin"; test -z "$(queue replay)" ;;
esac
REMOTE
}
start_receiver() {
    build/helios-labreceiver -listen "$server:$port" -state "$local_dir/state" \
        -registry "$local_dir/registry.json" -storage-key "$local_dir/receiver.key" \
        -cert "$local_dir/send/server.pem" -key "$local_dir/server.key" \
        -client-ca "$local_dir/client-roots.pem" >"$local_dir/receiver.log" 2>&1 &
    receiver_pid=$!
    for _ in {1..25}; do
        kill -0 "$receiver_pid" || return 1
        if python3 -c 'import socket,sys; socket.create_connection((sys.argv[1],int(sys.argv[2])),0.2).close()' "$server" "$port" 2>/dev/null; then
            return
        fi
        sleep 0.1
    done
    return 1
}
remote_run enqueue
remote_run outage
start_receiver
remote_run wrong-pin
remote_run foreign
remote_run deliver
test -f "$record"
if cmp -s "$record" "$local_dir/send/event"; then exit 1; fi
digest=$(sha256sum "$record")
kill "$receiver_pid"
wait "$receiver_pid" || true
receiver_pid=
start_receiver
remote_run enqueue
remote_run deliver
test "$digest" = "$(sha256sum "$record")"
test "$(find "$local_dir/state" -type f | wc -l)" -eq 1
kill "$receiver_pid"
wait "$receiver_pid" || true
receiver_pid=
cp -a "$local_dir/state" "$local_dir/restored"
verify_restore() {
    build/helios-labreceiver -verify-store -listen "$server:$port" \
        -state "$local_dir/restored" -registry "$local_dir/registry.json" -storage-key "$1"
}
report=$(verify_restore "$local_dir/receiver.key")
[[ $report == '{"stores":2,"records":1}' ]]
openssl rand -out "$local_dir/wrong.key" 32
if verify_restore "$local_dir/wrong.key" >/dev/null 2>&1; then exit 1; fi
echo 'PASS: restored ciphertext authenticates with the original storage key and rejects a different key'
echo 'PASS: outage preserves the spool, wrong receiver pin and cross-tenant event are rejected, delivery retires the event, and receiver restart deduplicates exact replay'
