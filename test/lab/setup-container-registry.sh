#!/bin/sh
# The lab registry's files for the container tests (test/net/container_*_linux_test.go), made once on a
# net VM that is a container box (test/lab/setup-container-box.sh): a registry directory, /root/reg,
# holding the registry's data with a few small images pushed and signed (apps/tool:v1, apps/tool-v2:v1,
# apps/tool-v3:v1 and the signature variants: unsigned, another key's, cosign's default bundle form),
# the two cosign key pairs, and digests.txt. The tests copy the directory, serve the copy over TLS with
# a CA of their own, and push the images they need beyond these (hostile layers, a layer to change a
# byte of) with crane and cosign from it.
#
# It needs the internet once, to fetch Alpine's minirootfs, and crane, cosign, docker-registry and
# openssl on the VM. It runs the registry in the `wan` namespace the box script makes. The tests also
# want a static crun at /root/ctlab/crun (FW_CT_CRUN): take bin/crun out of any built component with
# `tar -xOf containers-<version>.fwc bin/crun`. The images carry `rawsend`, the lab's static frame sender
# (test/lab/rawsend: `GOOS=linux CGO_ENABLED=0 go build -o rawsend ./test/lab/rawsend`); put it at /root/rawsend first, and
# delete img/rootfs.tar.gz to make the images again with a newer one.
#
#   ssh root@<test-vm> 'sh -s' < test/lab/setup-container-registry.sh
# The test registry for the M13 lab round, in the wan namespace: HTTPS on registry.example.net with a
# private CA, and the images the request needs, pushed with crane and signed with cosign.
set -eu
R=/root/reg
mkdir -p $R/data $R/img
cd $R
export COSIGN_PASSWORD= COSIGN_YES=true
if [ ! -f ca.pem ]; then
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=Lab registry CA" \
		-keyout ca.key -out ca.pem 2>/dev/null
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=registry.example.net" \
		-keyout srv.key -out srv.csr 2>/dev/null
	printf 'subjectAltName=DNS:registry.example.net,IP:198.51.100.10,IP:2001:db8:100::10\nextendedKeyUsage=serverAuth\n' > ext.cnf
	openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile ext.cnf -out srv.pem 2>/dev/null
fi
cat /etc/ssl/certs/ca-certificates.crt ca.pem > bundle.pem
export SSL_CERT_FILE=$R/bundle.pem
cat > config.yml <<EOC
version: 0.1
storage:
  filesystem:
    rootdirectory: $R/data
  delete:
    enabled: true
http:
  addr: :443
  tls:
    certificate: $R/srv.pem
    key: $R/srv.key
EOC
if ! { [ -f reg.pid ] && kill -0 "$(cat reg.pid)" 2>/dev/null; }; then
	setsid nohup ip netns exec wan docker-registry serve $R/config.yml > $R/registry.log 2>&1 < /dev/null &
	echo $! > reg.pid
	sleep 2
fi
curl -sS --cacert ca.pem https://registry.example.net/v2/ && echo "registry v2 ok (v4)"
curl -sS -6 --cacert ca.pem https://registry.example.net/v2/ && echo "registry v2 ok (v6)"

[ -f cosign.key ] || cosign generate-key-pair >/dev/null 2>&1
[ -f other.key ] || { cosign generate-key-pair --output-key-prefix other >/dev/null 2>&1; }

# The root filesystem: Alpine's minirootfs and the forging tool.
if [ ! -f img/rootfs.tar.gz ]; then
	wget -q -O img/minirootfs.tar.gz https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-minirootfs-3.24.0-x86_64.tar.gz ||
		wget -q -O img/minirootfs.tar.gz "$(wget -qO- https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/latest-releases.yaml | sed -n 's/^ *file: \(alpine-minirootfs-.*-x86_64.tar.gz\)$/https:\/\/dl-cdn.alpinelinux.org\/alpine\/v3.24\/releases\/x86_64\/\1/p' | head -1)"
	rm -rf img/root && mkdir -p img/root && tar -xzf img/minirootfs.tar.gz -C img/root
	install -m 0755 /root/rawsend img/root/usr/local/bin/rawsend
	(cd img/root && tar --numeric-owner -czf ../rootfs.tar.gz .)
fi
# A small layer per variant, so a tampered blob is no other image's.
layer() { # name, then lines of "path content"
	n=$1; shift
	rm -rf img/l-$n && mkdir -p img/l-$n/etc
	echo "$n" > img/l-$n/etc/variant
	"$@"
	(cd img/l-$n && tar --numeric-owner -czf ../l-$n.tar.gz .)
}
none() { :; }
badsleep() { mkdir -p img/l-v3/bin; printf '#!/bin/sh\nexit 3\n' > img/l-v3/bin/sleep; chmod 0755 img/l-v3/bin/sleep; }
push() { # repo:tag, extra layer
	crane append --oci-empty-base -f img/rootfs.tar.gz -f img/l-$2.tar.gz -t registry.example.net/$1-base >/dev/null 2>&1
	crane mutate --set-platform linux/amd64 -t registry.example.net/$1 registry.example.net/$1-base >/dev/null 2>&1
	crane digest registry.example.net/$1
}
sign() { # ref@digest, key prefix, extra flags
	cosign sign --key $2.key --tlog-upload=false $3 "$1" > $R/sign.log 2>&1 || { cat $R/sign.log; return 1; }
}
for v in v1 v2 unsigned other bundle tamper; do layer $v none; done
layer v3 badsleep
LEGACY="--new-bundle-format=false --use-signing-config=false"
: > digests.txt
for spec in "apps/tool:v1 v1 cosign" "apps/tool-v2:v1 v2 cosign" "apps/tool-v3:v1 v3 cosign" "apps/unsigned:v1 unsigned -" \
	"apps/other:v1 other other" "apps/bundle:v1 bundle cosign-bundle" "apps/tamper:v1 tamper cosign"; do
	set -- $spec
	d=$(push $1 $2)
	echo "$1 $d" >> digests.txt
	ref=registry.example.net/${1%%:*}@$d
	case $3 in
	-) ;;
	cosign-bundle) sign "$ref" cosign "--new-bundle-format=true --use-signing-config=false" ;;
	*) sign "$ref" $3 "$LEGACY" ;;
	esac
done
cat digests.txt
crane ls registry.example.net/apps/tool
crane ls registry.example.net/apps/bundle
crane manifest registry.example.net/apps/bundle:v1 >/dev/null && echo "bundle tag ok"
echo "--- cosign.pub"; cat cosign.pub
