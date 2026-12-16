#!/usr/bin/env bash
# crypto-inventory-scan.sh -- the config-truth half of the crypto register.
# Run from a jump host with reach to management planes. Output: TSV rows
# (host, service, finding) to feed register-import.py.
#
# This is recon for defense: read-only, no config changes.

set -u
OUT="${1:-crypto-inventory.tsv}"
echo -e "host\tservice\tfinding" > "$OUT"

add() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$OUT"; }

for host in $(cat "${HOSTS:-hosts.txt}"); do
  echo ">> $host" >&2

  # --- SSH key exchange algorithms (classical-only KEX is a register row)
  kex=$(ssh -o ConnectTimeout=5 -o BatchMode=yes "$host" \
        -o "KexAlgorithms=+diffie-hellman-group1-sha1" 2>/dev/null \
        -G "$host" 2>/dev/null | awk '/^kexalgorithms/{print $2}')
  [ -n "$kex" ] && add "$host" ssh "kex=$kex"

  # --- listening TLS services and their certs (key type + expiry)
  for port in 443 8443 9443 636 44300; do
    cert=$(timeout 6 bash -c "echo | openssl s_client -connect ${host}:${port} -servername ${host} 2>/dev/null" \
           | openssl x509 -noout -subject -dates -text 2>/dev/null)
    [ -z "$cert" ] && continue
    keytype=$(echo "$cert" | awk '/Public Key Algorithm/{print $3; exit}')
    expiry=$(echo  "$cert" | awk '/Not After/{print $4" "$5" "$7; exit}')
    sig=$(echo "$cert" | awk '/Signature Algorithm/{print $3; exit}' | head -1)
    add "$host" "tls:$port" "keytype=$keytype sig=$sig expiry=$expiry"
  done

  # --- local listeners (which of them terminate TLS is a follow-up)
  ss -tlpn 2>/dev/null | awk 'NR>1{print $4}' | sort -u | while read -r l; do
    add "$host" listener "$l"
  done
done

echo "wrote $OUT — merge into the register with the data-class and changeability columns"
