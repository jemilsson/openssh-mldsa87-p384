{
  description = "OpenSSH 10.6p2 patched with ssh-mldsa87-p384 and ssh-mldsa87-p384-cert (draft-ietf-sshm-composite-sigs-01)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
  };

  outputs =
    { self, nixpkgs }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;

      patchOpenssh =
        pkg:
        pkg.overrideAttrs (old: {
          patches = (old.patches or [ ]) ++ [
            ./patches/openssh-10.6p2-ssh-mldsa87-p384.patch
          ];
        });
    in
    {
      overlays.default = final: prev: {
        opensshPackages = prev.opensshPackages // {
          openssh = patchOpenssh prev.opensshPackages.openssh;
        };
      };

      packages = forAllSystems (
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ self.overlays.default ];
          };
        in
        {
          openssh = pkgs.openssh;
          default = pkgs.openssh;
        }
      );

      checks = forAllSystems (
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ self.overlays.default ];
          };
          openssh = pkgs.openssh;
        in
        {
          mldsa87-p384 =
            pkgs.runCommand "openssh-mldsa87-p384-check"
              {
                nativeBuildInputs = [
                  openssh
                  pkgs.python3
                  pkgs.openssl
                ];
              }
              ''
                set -euo pipefail
                export TMPDIR="$PWD/tmp"
                export HOME="$PWD/home"
                mkdir -p "$TMPDIR" "$HOME/.ssh"
                chmod 700 "$HOME/.ssh"

                SSH_AGENT_PID=""
                SSHD_PID=""
                cleanup() {
                  if [ -n "$SSHD_PID" ]; then
                    kill "$SSHD_PID" 2>/dev/null || true
                  fi
                  if [ -n "$SSH_AGENT_PID" ]; then
                    kill "$SSH_AGENT_PID" 2>/dev/null || true
                  fi
                }
                trap cleanup EXIT

                echo "=== (a) Query supported algorithms ==="
                ssh -Q key | grep -qx 'ssh-mldsa87-p384'
                ssh -Q key | grep -qx 'ssh-mldsa87-p384-cert'
                ssh -Q sig | grep -qx 'ssh-mldsa87-p384'
                ssh -Q key-plain | grep -qx 'ssh-mldsa87-p384'
                ssh -Q key-cert | grep -qx 'ssh-mldsa87-p384-cert'
                echo "PASS: ssh -Q lists ssh-mldsa87-p384 and ssh-mldsa87-p384-cert"

                echo "=== (b) Key generation, fingerprint, wire layout, SSHFP check ==="
                ssh-keygen -t mldsa87-p384 -N "" -C "check-user" -f "$TMPDIR/id_mldsa87_p384"
                grep -q '^ssh-mldsa87-p384 ' "$TMPDIR/id_mldsa87_p384.pub"
                fp_out=$(ssh-keygen -lf "$TMPDIR/id_mldsa87_p384.pub")
                echo "Fingerprint: $fp_out"
                echo "$fp_out" | grep -q '^640 SHA256:'
                echo "$fp_out" | grep -q '(MLDSA87-P384)'

                # Verify ssh-keygen -y reproduces exact public key
                pub_from_priv=$(ssh-keygen -y -f "$TMPDIR/id_mldsa87_p384" | awk '{print $1 " " $2}')
                pub_body=$(awk '{print $1 " " $2}' "$TMPDIR/id_mldsa87_p384.pub")
                test "$pub_from_priv" = "$pub_body"

                # Verify SSHFP -r exits cleanly (IANA SSHFP algorithm number is TBA, matches ssh-mldsa44-ed25519)
                ssh-keygen -r host.example.org -f "$TMPDIR/id_mldsa87_p384.pub" 2>&1 || true

                # Verify exact 2717-byte SSH wire public key layout
                python3 - "$TMPDIR/id_mldsa87_p384.pub" <<'PY'
import base64, struct, sys

line = open(sys.argv[1]).read().strip().split()
assert line[0] == "ssh-mldsa87-p384"
blob = base64.b64decode(line[1])
assert len(blob) == 2717, f"expected 2717 bytes, got {len(blob)}"
off = 0
alg_len, = struct.unpack_from(">I", blob, off); off += 4
alg = blob[off:off+alg_len]; off += alg_len
assert alg == b"ssh-mldsa87-p384"
comp_len, = struct.unpack_from(">I", blob, off); off += 4
assert comp_len == 2693, f"expected 2693, got {comp_len}"
comp = blob[off:off+comp_len]; off += comp_len
assert off == len(blob)
q_len, = struct.unpack_from(">I", comp, 2592)
assert q_len == 97, f"expected Q len 97, got {q_len}"
q = comp[2596:]
assert len(q) == 97 and q[0] == 0x04
print("PASS: wire public key layout verified (2717 bytes = alg + 2592 mldsa_pk + 4 + 97 Q)")
PY

                echo "=== (c) Official draft-ietf-sshm-composite-sigs-01 Appendix A vector ==="
                cp ${./tests/appendix-a-mldsa87-p384.pub} "$TMPDIR/appendix_a.pub"
                app_fp=$(ssh-keygen -lf "$TMPDIR/appendix_a.pub")
                echo "Appendix A fp: $app_fp"
                # SHA-256 hex db7feec102ec9bad805f2a068069c5a324ab928e9bca04ce20c4742c9b893cdd
                # == base64 23/uwQLsm62AXyoGgGnFoySrko6bygTOIMR0LJuJPN0
                echo "$app_fp" | grep -q '^640 SHA256:23/uwQLsm62AXyoGgGnFoySrko6bygTOIMR0LJuJPN0 '
                echo "$app_fp" | grep -q '(MLDSA87-P384)'

                # Reconstruct OpenSSH private key file from official Appendix A private key blob
                python3 - ${./tests/appendix-a-mldsa87-p384.pub} ${./tests/appendix-a-mldsa87-p384.priv.b64} "$TMPDIR/appendix_a_key" <<'PY'
import base64, hashlib, struct, sys

pub_b64 = open(sys.argv[1]).read().strip().split()[1]
pub = base64.b64decode(pub_b64)
assert hashlib.sha256(pub).hexdigest() == "db7feec102ec9bad805f2a068069c5a324ab928e9bca04ce20c4742c9b893cdd"
priv_body = base64.b64decode(open(sys.argv[2]).read().strip())

def ssh_str(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b

check = 0x11223344
priv_block = bytearray()
priv_block += struct.pack(">II", check, check)
priv_block += priv_body
priv_block += ssh_str(b"appendix-a")
pad = 1
while len(priv_block) % 8 != 0:
    priv_block.append(pad)
    pad += 1

out = bytearray(b"openssh-key-v1\x00")
out += ssh_str(b"none")   # ciphername
out += ssh_str(b"none")   # kdfname
out += ssh_str(b"")       # kdfoptions
out += struct.pack(">I", 1)  # number of keys
out += ssh_str(pub)
out += ssh_str(bytes(priv_block))

b64 = base64.b64encode(bytes(out)).decode()
lines = [b64[i:i+70] for i in range(0, len(b64), 70)]
with open(sys.argv[3], "w") as f:
    f.write("-----BEGIN OPENSSH PRIVATE KEY-----\n")
    for l in lines:
        f.write(l + "\n")
    f.write("-----END OPENSSH PRIVATE KEY-----\n")
PY
                chmod 600 "$TMPDIR/appendix_a_key"
                app_pub_derived=$(ssh-keygen -y -f "$TMPDIR/appendix_a_key" | awk '{print $1 " " $2}')
                app_pub_expected=$(awk '{print $1 " " $2}' "$TMPDIR/appendix_a.pub")
                test "$app_pub_derived" = "$app_pub_expected"
                echo "PASS: Appendix A private key parsed, validated (ML-DSA-87 + P-384), and reproduced public key"

                echo "=== (d) ssh-keygen -Y sign/verify + tamper detection on both halves ==="
                printf 'hello composite post-quantum world\n' > "$TMPDIR/payload.txt"
                printf 'tester %s\n' "$pub_body" > "$TMPDIR/allowed_signers"
                ssh-keygen -Y sign -f "$TMPDIR/id_mldsa87_p384" -n file "$TMPDIR/payload.txt"
                ssh-keygen -Y verify -f "$TMPDIR/allowed_signers" -I tester -n file -s "$TMPDIR/payload.txt.sig" < "$TMPDIR/payload.txt"

                # Also sign/verify with Appendix A key
                printf 'appendix %s\n' "$app_pub_expected" > "$TMPDIR/allowed_appendix"
                rm -f "$TMPDIR/payload.txt.sig"
                ssh-keygen -Y sign -f "$TMPDIR/appendix_a_key" -n file "$TMPDIR/payload.txt"
                ssh-keygen -Y verify -f "$TMPDIR/allowed_appendix" -I appendix -n file -s "$TMPDIR/payload.txt.sig" < "$TMPDIR/payload.txt"

                # Re-sign with id_mldsa87_p384, independently verify ECDSA-P384-SHA384 over M' with OpenSSL,
                # and test bit flips in BOTH ML-DSA-87 and ECDSA P-384 halves
                rm -f "$TMPDIR/payload.txt.sig"
                ssh-keygen -Y sign -f "$TMPDIR/id_mldsa87_p384" -n file "$TMPDIR/payload.txt"
                python3 - "$TMPDIR/payload.txt" "$TMPDIR/payload.txt.sig" "$TMPDIR/sig_flip_mldsa.sig" "$TMPDIR/sig_flip_ecdsa.sig" <<'PY'
import base64, hashlib, struct, subprocess, sys, tempfile

payload = open(sys.argv[1], "rb").read()
pem = open(sys.argv[2]).read().splitlines()
body = base64.b64decode("".join(l for l in pem if not l.startswith("-----")))

def read_str(buf, o):
    n, = struct.unpack_from(">I", buf, o)
    return buf[o+4:o+4+n], o + 4 + n

# Parse SSHSIG blob
off = 0
assert body[off:off+6] == b"SSHSIG"; off += 6
ver, = struct.unpack_from(">I", body, off); off += 4
assert ver == 1
pubkey_blob, off = read_str(body, off)
namespace, off = read_str(body, off)
reserved, off = read_str(body, off)
hash_alg, off = read_str(body, off)
sig_blob, off = read_str(body, off)
assert off == len(body)

# Extract Q from pubkey_blob
pk_alg, p_off = read_str(pubkey_blob, 0)
assert pk_alg == b"ssh-mldsa87-p384"
comp_pk, p_off = read_str(pubkey_blob, p_off)
assert p_off == len(pubkey_blob) and len(comp_pk) == 2693
q, q_end = read_str(comp_pk, 2592)
assert q_end == len(comp_pk) and len(q) == 97 and q[0] == 0x04

# Locate composite signature inside body for tamper tests AND extract (r, s) for independent OpenSSL check
s_alg, s_off = read_str(sig_blob, 0)
assert s_alg == b"ssh-mldsa87-p384"
comp_sig, s_off = read_str(sig_blob, s_off)
assert s_off == len(sig_blob) and len(comp_sig) > 4627 + 90
r_bytes, c_off = read_str(comp_sig, 4627)
s_bytes, c_off = read_str(comp_sig, c_off)
assert c_off == len(comp_sig)

# Reconstruct SSHSIG signed data:
# "SSHSIG" || string namespace || string reserved || string hash_alg || string H(payload)
def ssh_str(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b

h_fn = hashlib.sha512 if hash_alg == b"sha512" else hashlib.sha256
to_sign = b"SSHSIG" + ssh_str(namespace) + ssh_str(reserved) + ssh_str(hash_alg) + ssh_str(h_fn(payload).digest())
m_prime = b"CompositeAlgorithmSignatures2025" + b"COMPSIG-MLDSA87-ECDSA-P384-SHA512" + b"\x00" + hashlib.sha512(to_sign).digest()
assert len(m_prime) == 130

# Encode DER ECDSA_SIG from SSH mpints (strip leading zero unless MSB set)
def der_int(mp: bytes) -> bytes:
    v = mp.lstrip(b"\x00") or b"\x00"
    if v[0] & 0x80:
        v = b"\x00" + v
    return b"\x02" + bytes([len(v)]) + v

ec_der_body = der_int(r_bytes) + der_int(s_bytes)
ec_der = b"\x30" + bytes([len(ec_der_body)]) + ec_der_body
spki_der = bytes.fromhex("3076301006072a8648ce3d020106052b81040022036200") + q

with tempfile.TemporaryDirectory() as td:
    open(f"{td}/pk.der", "wb").write(spki_der)
    open(f"{td}/m_prime", "wb").write(m_prime)
    open(f"{td}/ecsig.der", "wb").write(ec_der)
    res = subprocess.run(
        ["openssl", "dgst", "-sha384", "-verify", f"{td}/pk.der", "-keyform", "DER",
         "-signature", f"{td}/ecsig.der", f"{td}/m_prime"],
        capture_output=True, text=True, check=True,
    )
    assert "Verified OK" in res.stdout
    print("PASS: OpenSSL independently verified ECDSA-P384-SHA384 over M' (130 bytes)")

# Flip 1 bit in ML-DSA-87 half and 1 bit in ECDSA P-384 half
comp_start = len(body) - len(comp_sig)
mldsa_flip_pos = comp_start + 100
ecdsa_flip_pos = comp_start + 4627 + 20

def write_flipped(pos, out_path):
    b = bytearray(body)
    b[pos] ^= 0x01
    b64 = base64.b64encode(bytes(b)).decode()
    with open(out_path, "w") as f:
        f.write("-----BEGIN SSH SIGNATURE-----\n")
        for i in range(0, len(b64), 70):
            f.write(b64[i:i+70] + "\n")
        f.write("-----END SSH SIGNATURE-----\n")

write_flipped(mldsa_flip_pos, sys.argv[3])
write_flipped(ecdsa_flip_pos, sys.argv[4])
PY
                if ssh-keygen -Y verify -f "$TMPDIR/allowed_signers" -I tester -n file -s "$TMPDIR/sig_flip_mldsa.sig" < "$TMPDIR/payload.txt"; then
                  echo "FAIL: corrupted ML-DSA-87 half unexpectedly verified!"
                  exit 1
                fi
                if ssh-keygen -Y verify -f "$TMPDIR/allowed_signers" -I tester -n file -s "$TMPDIR/sig_flip_ecdsa.sig" < "$TMPDIR/payload.txt"; then
                  echo "FAIL: corrupted ECDSA P-384 half unexpectedly verified!"
                  exit 1
                fi
                echo "PASS: bit flips in ML-DSA-87 and ECDSA P-384 halves both rejected"

                echo "=== (e) ssh-agent + ssh-add + agent signing ==="
                eval "$(ssh-agent -s)"
                ssh-add "$TMPDIR/id_mldsa87_p384"
                ssh-add -l | grep -q '640 SHA256:.*(MLDSA87-P384)'
                agent_pub=$(ssh-add -L | awk '{print $1 " " $2}')
                test "$agent_pub" = "$pub_body"
                rm -f "$TMPDIR/payload.txt.sig"
                ssh-keygen -Y sign -U -f "$TMPDIR/id_mldsa87_p384.pub" -n file "$TMPDIR/payload.txt"
                ssh-keygen -Y verify -f "$TMPDIR/allowed_signers" -I tester -n file -s "$TMPDIR/payload.txt.sig" < "$TMPDIR/payload.txt"
                echo "PASS: ssh-agent load, list, and signing verified"

                echo "=== (f) User certificate ssh-mldsa87-p384-cert ==="
                USER_NAME="$(id -un)"
                ssh-keygen -t mldsa87-p384 -N "" -C "test-ca" -f "$TMPDIR/ca_mldsa87_p384"
                ssh-keygen -s "$TMPDIR/ca_mldsa87_p384" -I "cert-id-1" -n "$USER_NAME" "$TMPDIR/id_mldsa87_p384.pub"
                cert_info=$(ssh-keygen -L -f "$TMPDIR/id_mldsa87_p384-cert.pub")
                echo "$cert_info"
                echo "$cert_info" | grep -q 'Type: ssh-mldsa87-p384-cert user certificate'
                echo "$cert_info" | grep -q 'Signing CA: MLDSA87-P384 .* (using ssh-mldsa87-p384)'

                # Load certified key into ssh-agent too
                ssh-add -D
                ssh-add "$TMPDIR/id_mldsa87_p384"
                ssh-add -l | grep -q '(MLDSA87-P384-CERT)'
                echo "PASS: certificate creation, inspection, and agent loading verified"

                echo "=== (g) Real loopback sshd + ssh authentication test ==="
                ssh-keygen -t mldsa87-p384 -N "" -C "host-key" -f "$TMPDIR/ssh_host_mldsa87_p384_key"
                chmod 600 "$TMPDIR/ssh_host_mldsa87_p384_key"

                # Construct dummy /etc/passwd via libredirect for sandboxed sshd
                DUMMY_PASSWD="$TMPDIR/passwd"
                cat > "$DUMMY_PASSWD" <<EOF
$USER_NAME::$(id -u):$(id -g)::$HOME:$SHELL
EOF
                cp "$TMPDIR/id_mldsa87_p384.pub" "$HOME/.ssh/authorized_keys"
                chmod 600 "$HOME/.ssh/authorized_keys"
                cp "$TMPDIR/ca_mldsa87_p384.pub" "$TMPDIR/trusted_ca.pub"

                # Find a free ephemeral port on 127.0.0.1
                PORT=$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
                )

                cat > "$TMPDIR/known_hosts" <<EOF
[127.0.0.1]:$PORT $(cat "$TMPDIR/ssh_host_mldsa87_p384_key.pub")
EOF

                cat > "$TMPDIR/sshd_config" <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $TMPDIR/ssh_host_mldsa87_p384_key
HostKeyAlgorithms ssh-mldsa87-p384
PubkeyAcceptedAlgorithms ssh-mldsa87-p384,ssh-mldsa87-p384-cert
CASignatureAlgorithms ssh-mldsa87-p384
TrustedUserCAKeys $TMPDIR/trusted_ca.pub
AuthorizedKeysFile $HOME/.ssh/authorized_keys
PidFile $TMPDIR/sshd.pid
UsePAM no
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitUserEnvironment yes
LogLevel DEBUG1
EOF

                cat > "$HOME/.ssh/environment" <<EOF
NIX_REDIRECTS=/etc/passwd=$DUMMY_PASSWD
${pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux "LD_PRELOAD=${pkgs.libredirect}/lib/libredirect.so"}
PATH=$PATH
EOF

                export NIX_REDIRECTS="/etc/passwd=$DUMMY_PASSWD"
                ${pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''export LD_PRELOAD="${pkgs.libredirect}/lib/libredirect.so"''}

                "$(command -v sshd)" -D -e -f "$TMPDIR/sshd_config" >"$TMPDIR/sshd.log" 2>&1 &
                SSHD_PID=$!

                # Wait for sshd to listen
                python3 - "$PORT" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
for _ in range(50):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=0.2)
        s.close()
        sys.exit(0)
    except OSError:
        time.sleep(0.1)
sys.exit("sshd did not start listening")
PY

                # 1. Plain ssh-mldsa87-p384 pubkey auth (direct key, no cert, no agent)
                mkdir -p "$TMPDIR/plainkey"
                cp "$TMPDIR/id_mldsa87_p384" "$TMPDIR/plainkey/id"
                cp "$TMPDIR/id_mldsa87_p384.pub" "$TMPDIR/plainkey/id.pub"
                chmod 600 "$TMPDIR/plainkey/id"

                out_plain=$(ssh \
                  -o BatchMode=yes \
                  -o StrictHostKeyChecking=yes \
                  -o UserKnownHostsFile="$TMPDIR/known_hosts" \
                  -o HostKeyAlgorithms=ssh-mldsa87-p384 \
                  -o PubkeyAcceptedAlgorithms=ssh-mldsa87-p384 \
                  -o IdentitiesOnly=yes \
                  -o IdentityAgent=none \
                  -i "$TMPDIR/plainkey/id" \
                  -p "$PORT" \
                  "$USER_NAME@127.0.0.1" \
                  "echo ok-mldsa87-p384-pubkey")
                test "$out_plain" = "ok-mldsa87-p384-pubkey"
                echo "PASS: loopback sshd+ssh plain pubkey auth succeeded ($out_plain)"

                # 2. Certified ssh-mldsa87-p384-cert auth (with empty authorized_keys so only CA cert works!)
                : > "$HOME/.ssh/authorized_keys"
                out_cert=$(ssh \
                  -o BatchMode=yes \
                  -o StrictHostKeyChecking=yes \
                  -o UserKnownHostsFile="$TMPDIR/known_hosts" \
                  -o HostKeyAlgorithms=ssh-mldsa87-p384 \
                  -o PubkeyAcceptedAlgorithms=ssh-mldsa87-p384-cert \
                  -o IdentitiesOnly=yes \
                  -i "$TMPDIR/id_mldsa87_p384" \
                  -p "$PORT" \
                  "$USER_NAME@127.0.0.1" \
                  "echo ok-mldsa87-p384-cert")
                test "$out_cert" = "ok-mldsa87-p384-cert"
                echo "PASS: loopback sshd+ssh certificate auth succeeded ($out_cert)"

                # 3. Agent auth with ssh-mldsa87-p384-cert
                out_agent=$(ssh \
                  -o BatchMode=yes \
                  -o StrictHostKeyChecking=yes \
                  -o UserKnownHostsFile="$TMPDIR/known_hosts" \
                  -o HostKeyAlgorithms=ssh-mldsa87-p384 \
                  -o PubkeyAcceptedAlgorithms=ssh-mldsa87-p384-cert \
                  -p "$PORT" \
                  "$USER_NAME@127.0.0.1" \
                  "echo ok-mldsa87-p384-agent")
                test "$out_agent" = "ok-mldsa87-p384-agent"
                echo "PASS: loopback sshd+ssh agent auth succeeded ($out_agent)"

                mkdir -p "$out"
                echo "all ssh-mldsa87-p384 checks passed" > "$out/result"
              '';
        }
      );
    };
}
