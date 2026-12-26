set -eu
r=/usr/local/bin/runner
printf '%s' '[{"name":"alice","uid":2001,"gid":2001,"enabled":true},{"name":"bob","uid":2002,"gid":2002,"enabled":true}]' | "$r" sync
"$r" exec alice 2001 'id; pwd; echo ready > keep'
job() { printf '{"id":"%s","user":{"name":"alice","uid":2001,"gid":2001,"enabled":true},"limit":%d,"script":"%s"}' "$1" "$2" "$3" | "$r" start; }
job a 6 'id; echo example'
sleep 1
job b 1 'sleep 10'
sleep 2
job c 30 'sleep 20'
sleep .4
"$r" cancel c
sleep 2
"$r" status a | grep SUCCEEDED
"$r" status b | grep TIMEOUT
"$r" status c | grep CANCELLED
job a 6 'echo never-run' | grep example

printf '%s' '{"id":"interactive","user":{"name":"alice","uid":2001,"gid":2001,"enabled":true},"limit":10,"script":"export ALLOC_TEST=ready\nexec sleep 20"}' | "$r" reserve interactive
sleep 1
if "$r" attach bob 2002 interactive </dev/null; then exit 1; fi
printf 'echo "$ALLOC_TEST";exit\n' | "$r" attach alice 2001 interactive |grep ready
"$r" cancel interactive
sleep 2
"$r" status interactive |grep CANCELLED
if "$r" attach alice 2001 interactive </dev/null; then exit 1; fi
