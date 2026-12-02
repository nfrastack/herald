# nfrastack/herald

Automated DNS records from Docker, Podman, Traefik, Caddy, Tailscale, ZeroTier, and more.

Herald watches your infrastructure and keeps DNS records in sync across eighteen providers, local files, and zone files using one unified configuration syntax. Whether you are labeling containers, polling reverse proxies, or pushing records through the API server, Herald fits servers, containers, and homelabs alike.

## Features

- Nine Input providers - Docker, Podman, Caddy, Traefik, ZeroTier, Tailscale, file, remote, system
- Outputs - DNS, hosts files, zone files, remote forwarding
- Eighteen DNS providers - Cloudflare, Route 53, PowerDNS, DigitalOcean, and more
- API server - scoped client uploads with per client domain allowlists
- State tracking - presence detection, change detection, stale record expiry
- Discovery - container event streams with polling backstop, interval polling
- Secrets - `env://`, `file://` expansion for every credential

Most features work out of the box in the free Community edition. Some advanced features require a [Supporter license](https://nfrastack.com/herald/editions).

## Get Started

Run with the container:

```bash
docker run -d \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -e DOMAIN_01_NAME=example.com \
  -e CLOUDFLARE_API_TOKEN=secret \
  docker.io/nfrastack/herald:latest
```

Or grab a [precompiled binary](https://nfrastack.com/herald/install), build [from source](https://nfrastack.com/herald/install), or use the [NixOS module](https://nfrastack.com/herald/nixos) and use the configuration file to perform advanced functions.

## Documentation

All documentation lives at [nfrastack.com/herald](https://nfrastack.com/herald):

| Section                                                | Contents                                              |
| ------------------------------------------------------ | ----------------------------------------------------- |
| [Install](https://nfrastack.com/herald/install)        | Containers, binaries, source, NixOS module            |
| [Guides](https://nfrastack.com/herald/guides/quickstart) | Quickstart, configuration, inputs, outputs, API server |
| [Reference](https://nfrastack.com/herald/reference/cli) | CLI flags, config keys, DNS providers                 |
| [Container](https://nfrastack.com/herald/container)    | Image usage, environment variables, upgrading         |
| [Editions](https://nfrastack.com/herald/editions)      | Community vs Supported feature comparison             |

## Editions

Herald uses an open-core model. The Community Edition is free and open source under AGPL-3.0-or-later. Upgrading to a Supporter Edition is licensed under a proprietary commercial license and unlocks advanced features while directly funding ongoing development. See the full [edition comparison](https://nfrastack.com/herald/editions).

## Support

If you found a bug, please submit a [Bug Report](https://github.com/nfrastack/herald/issues/new). Usage questions will be closed as `not-a-bug`.

For implementation help, consulting, or Supported edition licenses, reach out at [code+herald@nfrastack.com](mailto:code+herald@nfrastack.com) or visit [nfrastack.com/herald/support](https://nfrastack.com/herald/support).

## License

This project is dual licensed:

- The [GNU Affero General Public License v3.0 or later](LICENSE) is a free software license covering the Community Edition ensuring your freedom to use, modify, and distribute the software with the condition that modified versions are distributed under the same license.
- The proprietary [Nfrastack Supporter License v1 (NSLv1)](https://nfrastack.com/herald/license/nsl) governs the Supported Edition (`supported/`), unlocking advanced capabilities along with license compliance and direct support.

Each file in this project carries an SPDX license identifier following the [REUSE guidelines](https://reuse.software/); the full texts of both licenses are available in the [LICENSES](LICENSES) directory.

The container image packaging (`container/`) is licensed separately under the MIT License - see [container/LICENSE](container/LICENSE), the bundled `herald` binary inside the image is licensed as described above, not under MIT.

## Copyright

Copyright (C) 2026 [Nfrastack](https://nfrastack.com)
