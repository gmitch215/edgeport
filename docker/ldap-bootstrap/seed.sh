#!/bin/sh
# osixia restarts slapd once after first-start init, so an early answer can drop mid-load; retry
# until every DN in seed.ldif exists, then touch /tmp/seeded for the compose healthcheck
set -u

URI=ldap://openldap:389
ADMIN=cn=admin,dc=example,dc=org

apk add --no-cache openldap-clients >/dev/null || exit 1

until ldapwhoami -x -H $URI -D $ADMIN -w admin >/dev/null 2>&1; do sleep 1; done

for _ in $(seq 1 30); do
	ldapadd -c -x -H $URI -D $ADMIN -w admin -f /bootstrap/seed.ldif >/dev/null 2>&1
	missing=0
	for dn in $(sed -n 's/^dn: //p' /bootstrap/seed.ldif); do
		ldapsearch -x -H $URI -D $ADMIN -w admin -b "$dn" -s base dn >/dev/null 2>&1 || missing=1
	done
	if [ $missing -eq 0 ]; then
		touch /tmp/seeded
		echo ldap-seed-complete
		exec tail -f /dev/null
	fi
	sleep 2
done
exit 1
