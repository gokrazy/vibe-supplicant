#!/bin/sh
# Makes the certificates of an EAP scenario (see EAP= in run.sh) in directory $1:
# a test CA (ca.pem),
# the server's certificate for the name $2 (server.pem, server.key)
# and the client's for the identity $3 (alice.pem, alice.key).
# Needs openssl.
set -eu
cd "$1"
key() { echo -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes; }
# shellcheck disable=SC2046
openssl req -x509 $(key) -days 1 -subj '/CN=hwsim test CA' \
	-addext 'basicConstraints=critical,CA:true' -addext 'keyUsage=critical,keyCertSign' \
	-keyout ca.key -out ca.pem
sign() { # <name> <subject> <extensions>
	# shellcheck disable=SC2046
	openssl req $(key) -subj "$2" -keyout "$1.key" -out "$1.csr"
	printf '%s\n' "$3" > "$1.ext"
	openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile "$1.ext" -out "$1.pem"
	rm "$1.csr" "$1.ext"
}
sign server "/CN=$2" "subjectAltName=DNS:$2
extendedKeyUsage=serverAuth"
sign alice "/CN=$3" 'extendedKeyUsage=clientAuth'
