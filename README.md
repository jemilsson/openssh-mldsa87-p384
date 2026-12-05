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
- Built on OpenSSH 10.6p2's bundled libcrux ML-DSA-87 portable implementation and OpenSSL NIST P-384 (`ecdsa-with-SHA384` over `M'`), guarded by `USE_MLDSA && WITH_OPENSSL`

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
