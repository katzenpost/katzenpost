# katzenpost

[![Go Reference](https://pkg.go.dev/badge/github.com/katzenpost/katzenpost.svg)](https://pkg.go.dev/github.com/katzenpost/katzenpost)
[![linux unit tests](https://github.com/katzenpost/katzenpost/actions/workflows/linux.yml/badge.svg?branch=main)](https://github.com/katzenpost/katzenpost/actions/workflows/linux.yml)
[![Release](https://img.shields.io/github/v/release/katzenpost/katzenpost)](https://github.com/katzenpost/katzenpost/releases/latest)

This repository holds two things for the [Katzenpost](https://katzenpost.network) post-quantum
mix network:

1. `kpclientd`, the client daemon through which applications reach the mixnet, shipped as the
   `kpclientd` package;
2. everything else, which is mostly server-side mixnet infrastructure: the mix server, the
   directory authority, the courier and replica that carry
   [Pigeonhole](https://katzenpost.network/docs/pigeonhole_explained/)'s asynchronous
   communication, and the operator tools, shipped as the `katzenpost` package.

The design is in the [Echomix paper](https://arxiv.org/abs/2501.02933). Katzenpost is
pre-alpha and has not been audited.

![An application talks to kpclientd, which sends Sphinx packets through the gateway and the mix layers to a service node, whose courier relays Pigeonhole messages to the replicas. The directory authorities publish the PKI document that every node and client reads.](docs/architecture.svg)

## kpclientd

Applications such as [katzenqt](https://github.com/katzenpost/katzenqt) and
[hushphone](https://github.com/katzenpost/hushphone) connect to `kpclientd`; to write one, use
[thin_client](https://github.com/katzenpost/thin_client). The
[latest release](https://github.com/katzenpost/katzenpost/releases/latest) has `kpclientd`
debs for Debian 13, Debian forky and Ubuntu 24.04 and 26.04, configured for namenlos, the public
network, and archives for Linux, macOS and Windows:

```sh
curl -LO https://github.com/katzenpost/katzenpost/releases/latest/download/kpclientd_debian-13_amd64.deb
sudo apt install ./kpclientd_debian-13_amd64.deb
systemctl --user enable --now kpclientd
```

Or build it from source:

```sh
make kpclientd
mkdir -p "$XDG_RUNTIME_DIR/katzenpost"
cmd/kpclientd/kpclientd -c docker/client-configs/namenlos.toml
```

### Thin-client socket and sandboxing

The thin-client socket is trusted local IPC. `kpclientd` treats any peer that can connect as
the local user's own application. Sandboxing is the deployer's responsibility, not this
project's. The thin-client transport layer is pluggable, so a deployment can add its own boundary.

There are two supported choices:

- A filesystem Unix socket, for example under `$XDG_RUNTIME_DIR`, protected by file permissions.
  Put the path in `Address` and remove the abstract address from the config:

  ```toml
  [Listen]
    [Listen.Unix]
      Address = "$XDG_RUNTIME_DIR/katzenpost/kpclientd.sock"
  ```

- The abstract socket `@katzenpost`, for ease of setup. On Linux any process in the same network
  namespace can reach it, unless you restrict it with seccomp/eBPF, AppArmor, containers or similar.
  If you will not restrict it, drop it.

Because the peer is trusted, `kpclientd` does not time out an idle client between requests and
does not drop queued responses. See the [threat model](https://katzenpost.network/docs/threat_model/).

## Server-side infrastructure

The `katzenpost` deb installs the servers and operator tools, with `kpserver@`, `kpauthority@`
and `kpreplica@` as systemd template units, shipped disabled. See the
[admin guide](https://katzenpost.network/docs/admin_guide/), [kno](https://github.com/katzenpost/kno),
which builds and checks a network, and [CONFIG_CHANGES.md](CONFIG_CHANGES.md) when you upgrade.
To run a test network on one machine with podman or docker:

```sh
make -C docker start wait run-ping
make -C docker stop
```

## Release verification

Each release tag's message carries a [git-bolt](https://github.com/servil-software-factory/git-bolt)
ID, a BLAKE3 commitment over the commit's tree and history that does not depend on SHA-1.
To check a release, install git-bolt and run `git bolt check vX.Y.Z --expect <id>`.
Contributors need not install anything; see [RELEASING.md](RELEASING.md).

## Docs

- [Engineering Katzenpost](docs/ENGINEERING.md): building, testing, CI and releases, with
  notes on the [cryptography](docs/cryptography.md)
- [Documentation](https://katzenpost.network/docs/), [specifications](https://katzenpost.network/docs/specs/),
  [threat model](https://katzenpost.network/research/Threat_Model_Doc.pdf) and
  [literature review](https://katzenpost.network/research/Literature_overview__website_version.pdf)
- [hpqc](https://github.com/katzenpost/hpqc), the cryptography library; [all repositories](https://github.com/katzenpost);
  [Zulip](https://katzenpost.zulipchat.com/)

## License

AGPL-3.0-only; see [LICENSE](LICENSE). [Donations](https://opencollective.com/the-katzenpost-software-project)
are welcome. Funded by the EU Horizon 2020 programme (grant No 653497, Panoramix), the Samsung
Next Stack Zero grant, and NLnet's [NGI0 PET](https://nlnet.nl/PET) (No 825310) and
[NGI Assure](https://nlnet.nl/assure) (No 957073) funds, with financial support from the
European Commission's Next Generation Internet programme.
