#!/bin/sh
# throwaway test CA and server certificate for the openldap-tls service; the output is gitignored
set -eu

out="$(cd "$(dirname "$0")" && pwd)/certs"
mkdir -p "$out"
cd "$out"
[ -f ca.crt ] && [ -f ldap.crt ] && [ -f ldap.key ] && exit 0

openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj '/CN=edgeport test CA' \
	-keyout ca.key.new -out ca.crt.new 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj '/CN=localhost' -keyout ldap.key.new -out ldap.csr 2>/dev/null
printf '%s\n' \
	'basicConstraints=CA:FALSE' \
	'keyUsage=digitalSignature,keyEncipherment' \
	'extendedKeyUsage=serverAuth' \
	'subjectAltName=DNS:localhost,DNS:openldap-tls,IP:127.0.0.1' > ldap.ext
openssl x509 -req -in ldap.csr -CA ca.crt.new -CAkey ca.key.new -set_serial 1 -days 3650 \
	-extfile ldap.ext -out ldap.crt.new 2>/dev/null
chmod 644 ldap.key.new
mv -f ca.key.new ca.key
mv -f ca.crt.new ca.crt
mv -f ldap.key.new ldap.key
mv -f ldap.crt.new ldap.crt
