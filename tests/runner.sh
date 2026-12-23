set -eu
r=/usr/local/bin/runner
printf '%s' '[{"name":"alice","uid":2001,"gid":2001,"enabled":true},{"name":"bob","uid":2002,"gid":2002,"enabled":true}]' | "$r" sync
"$r" exec alice 2001 'id; pwd; echo ready > keep'
job() { printf '{"id":"%s","user":{"name":"alice","uid":2001,"gid":2001,"enabled":true},"limit":%d,"script":"%s"}' "$1" "$2" "$3" | "$r" start; }
job a 6 'id; echo example'
job b 1 'sleep 10'
job c 30 'sleep 20'
sleep .4
"$r" cancel c
sleep 2
"$r" status a | grep SUCCEEDED
"$r" status b | grep TIMEOUT
"$r" status c | grep CANCELLED
job a 6 'echo never-run' | grep example
