#!/bin/bash
set -euo pipefail
umask 077

tls_dir=/etc/nginx/apply-cse-tls
install -d -m 0700 "$tls_dir"
exec 9>"$tls_dir/.lock"
flock 9

stage=$(mktemp -d "$tls_dir/cert.XXXXXXXX")
cleanup() {
    if [ "$(readlink "$tls_dir/current" || true)" != "${stage##*/}" ]; then
        rm -rf -- "$stage"
    fi
}
trap cleanup EXIT
bundle="$stage/bundle.pem"
fullchain="$stage/fullchain.pem"
privkey="$stage/privkey.pem"
head -c 65537 > "$bundle"
if [ "$(wc -c < "$bundle")" -gt 65536 ]; then
    echo 'Certificate bundle exceeds 64 KiB' >&2
    exit 1
fi

awk '
    /^-----BEGIN CERTIFICATE-----$/ { certificate = 1 }
    certificate { print }
    /^-----END CERTIFICATE-----$/ { certificate = 0 }
' "$bundle" > "$fullchain"
openssl pkey -in "$bundle" -out "$privkey"
rm "$bundle"
openssl verify -purpose sslserver -verify_hostname apply.cse.snu.ac.kr \
    -untrusted "$fullchain" "$fullchain" > /dev/null
cert_public_key=$(openssl x509 -in "$fullchain" -noout -pubkey)
key_public_key=$(openssl pkey -in "$privkey" -pubout)
if [ "$cert_public_key" != "$key_public_key" ]; then
    echo 'Certificate and private key do not match' >&2
    exit 1
fi

previous=''
new_expiry=$(openssl x509 -in "$fullchain" -noout -enddate)
if [ -L "$tls_dir/current" ]; then
    previous=$(readlink "$tls_dir/current")
    new_fingerprint=$(openssl x509 -in "$fullchain" -noout -fingerprint -sha256)
    previous_fingerprint=$(openssl x509 -in "$tls_dir/current/fullchain.pem" -noout -fingerprint -sha256)
    if [ "$new_fingerprint" = "$previous_fingerprint" ]; then
        if [ ! -f "$tls_dir/current/loaded" ]; then
            nginx -t
            systemctl reload nginx
            touch "$tls_dir/current/loaded"
        fi
        echo 'Certificate is already installed'
        exit 0
    fi
    previous_expiry=$(openssl x509 -in "$tls_dir/current/fullchain.pem" -noout -enddate)
    if [ "$(date -u -d "${new_expiry#notAfter=}" +%s)" -le "$(date -u -d "${previous_expiry#notAfter=}" +%s)" ]; then
        echo 'Incoming certificate does not expire later than the installed certificate' >&2
        exit 1
    fi
fi

ln -s "${stage##*/}" "$stage/current"
mv -Tf "$stage/current" "$tls_dir/current"
if ! nginx -t || ! systemctl reload nginx; then
    if [ -n "$previous" ]; then
        ln -s "$previous" "$stage/current"
        mv -Tf "$stage/current" "$tls_dir/current"
    else
        rm "$tls_dir/current"
    fi
    exit 1
fi

touch "$stage/loaded"
if [ -n "$previous" ]; then
    rm -f -- "$tls_dir/$previous/fullchain.pem" "$tls_dir/$previous/privkey.pem" "$tls_dir/$previous/loaded"
    rmdir -- "$tls_dir/$previous"
fi
printf 'Installed certificate valid until %s\n' "${new_expiry#notAfter=}"
