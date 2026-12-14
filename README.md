# openssh-mldsa87-p384

NixOS flake and patch adding `ssh-mldsa87-p384` and `ssh-mldsa87-p384-cert` composite post-quantum signatures to OpenSSH 10.6p2.

Implements:
- `draft-ietf-sshm-composite-sigs-01` (`ssh-mldsa87-p384` and `ssh-mldsa87-p384-cert`)
- `draft-ietf-lamps-pq-composite-sigs-19` (`id-MLDSA87-ECDSA-P384-SHA512`)

## What It Provides

- `ssh-keygen -t mldsa87-p384` key generation, `-lf` fingerprinting, `-Y sign/verify`, and `-s` / `-L` certificates (`ssh-mldsa87-p384-cert`)
- `ssh-agent` and `ssh-add` support (plain keys and certificates, including key shielding)
- `ssh` and `sshd` hostkey, publickey, and certificate authentication (`id_mldsa87_p384`, `ssh_host_mldsa87_p384_key`)
- `ssh-keyscan` and `ssh-keysign` support
- Built on OpenSSH 10.6p2's bundled libcrux ML-DSA-87 portable implementation and OpenSSL NIST P-384 (`ecdsa-with-SHA384` over `M'`), guarded by `USE_MLDSA` (key type registration) and `WITH_OPENSSL` (`ssh-mldsa-ecdsa.c` body and the `ssh-add` default file); upstream adds `ssh-mldsa-ecdsa.o` to `LIBSSH_OBJS` unconditionally

## Provenance

This is a backport of the upstream OpenSSH implementation in `openssh/openssh-portable` (`master`, post-10.6p2) onto OpenSSH 10.6p2 (`V_10_6_P2`, `d449e662b6b8b8cb20e852d8084c269af1c5e8f1`). It replaces the earlier hand-written patch. `ssh-mldsa-ecdsa.c` and the `ssh_mldsa_composite_m_prime()` refactor in `ssh-mldsa-eddsa.c` are verbatim upstream.

Upstream commits backported, in `master` order:

- `fc6f265302adcbf88c5b4273e9cc9f4e5f81ab94`: add composite ML-DSA-87/ECDSA-P384 as `ssh-mldsa87-p384` / `ssh-mldsa87-p384-cert`
- `8ff3e6f9ec6594f46b46ff8dfeb41cbed3c61b1a`: mention `mldsa87-p384` key type in `ssh-keygen.1`
- `995a89e434f05ba13ccbfe9cc026322c6bce2af3`: remaining `mldsa87_p384` bits in `ssh-keygen.1`
- `3818a3ea07024ef000380d4f5cf6b560aa396430`: add missing `ssh-mldsa-ecdsa.c`
- `ad8bbb13034a59bc04c2f68c4717ca782dbc7cc0`: regress and unit tests, including testdata
- `3faca290fadf9c97955f0ee9db693e290a168617`: move OPENSSL guard to Makefile (the upstream diff is a trailing blank line in `ssh-mldsa-ecdsa.c`; included verbatim)
- `acb35033def774efcce941b470adba3a8aed7bda`: enable `ssh-mldsa87-p384` and `ssh-mldsa87-p384-cert` in the default `PubkeyAcceptedAlgorithms` proposal, after `ssh-mldsa44-ed25519`
- `b99a212a5767db0e72a74904006e5dfb31fc8db8`: add `ssh-mldsa87-p384` to `SSH_ALLOWED_CA_SIGALGS`
- `55602ea279871fe1c0badb5827b7e3fc15b12522`: reshuffle `WITH_OPENSSL` guard in `ssh-add.c`
- `2d9647f2781187910912ff805103462f96ee231b`: `ssh-keygen.1` fixes (`mldsa87_p384` to `mldsa87-p384`, `MLDSA87-P384` file descriptions)
- `cdb5db9911bd2e5cf2e92cb8add3ef731274fbec`: `ssh_host_mldsa87_p384_key` in `Makefile.in` PATHSUBS

Differences from upstream `master` are 10.6p2 adaptation only; no cryptographic or protocol change:

- `$OpenBSD:` and date lines touched by upstream commits are kept at their 10.6p2 values, except files whose 10.6p2 and upstream-parent versions matched (`authfd.c`, `authfile.c`, `libcrux-mlkem-mldsa.c`, `pathnames.h`, `ssh-mldsa-eddsa.c`, `sshkey.h`), which keep the upstream bump.
- `myproposal.h`: only the `ssh-mldsa87-p384` insertions are taken. The unrelated reordering in `b99a212a5` and the modern-algorithm ordering in `3e691fba99c89cf05a235d807c1fafc70584177c` are not applied; 10.6p2 ordering of all other algorithms is retained.
- `ssh-add.c` and `readconf.c`: `id_mldsa87_p384` is added after `id_mldsa44_ed25519`, under `WITH_OPENSSL` in `ssh-add.c`. The `55602ea2` reshuffle assumes the post-10.6p2 ES384-SK default-files layout that 10.6p2 does not have.
- `Makefile.in` PATHSUBS: adds both the `ssh_host_mldsa44_ed25519_key` line (missing in 10.6p2) and `ssh_host_mldsa87_p384_key`.
- `ssh-keygen.1` hunks are applied onto 10.6p2 text. `regress/integrity.sh` `startoffset=6100` and `regress/pubkey-priority.sh` order are taken from upstream; nixpkgs packaging does not run `regress/`, so those are carried for parity, not exercised by the Nix build.
- Not backported: `3e691fba9` (default identity-file reordering for all key types), `417442682444cc3bf439b7e846f8431220c1ed0f` (libcrux-v0.0.8 vendored update; 10.6p2 libcrux is retained, only the ML-DSA-87 `#if 0` removal from `fc6f2653` is taken), `83cd7f35b91b37690b610c494ee7415672bdb913` (generated `.depend`), and the unrelated ES384 FIDO commits.

`ssh -Q key` lists both `ssh-mldsa87-p384` and `ssh-mldsa87-p384-cert`, and both are enabled by default in `PubkeyAcceptedAlgorithms` (plain) and the cert proposal.

## Usage

### NixOS Overlay

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    openssh-mldsa87-p384.url = "github:<owner>/openssh-mldsa87-p384";
  };

  outputs = { nixpkgs, openssh-mldsa87-p384, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        {
          nixpkgs.overlays = [ openssh-mldsa87-p384.overlays.default ];
          services.openssh.enable = true;
        }
      ];
    };
  };
}
```

### Build and Test

```sh
nix build .#openssh
nix flake check
```

### Quick Start

```sh
ssh-keygen -t mldsa87-p384 -f ~/.ssh/id_mldsa87_p384
ssh-keygen -lf ~/.ssh/id_mldsa87_p384.pub
ssh -Q key | grep mldsa87
```

## License

- Flake and tests: MIT ([LICENSE](./LICENSE))
- OpenSSH patch: ISC / BSD matching OpenSSH ([LICENSE](./LICENSE))
