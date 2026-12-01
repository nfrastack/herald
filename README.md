# Herald

Automate DNS record management for containers and services. Herald monitors Containers from Docker, Reverse Proxies like Caddy and Traefik, VPNs like Tailscale and ZeroTier, and other sources to automatically create and manage DNS records to upstream providers or to local filesystems without manual intervention.

> **Commercial/Enterprise Users:**
>
> This tool is free to use for all users. However, if you are using Herald in a commercial or enterprise environment, please consider purchasing a license to support ongoing development and receive priority support. If this is useful to your organization and you wish to support the project [please reach out](mailto:code+herald@nfrastack.com).

Full documentation lives at **[nfrastack.com/herald](https://nfrastack.com/herald)** - guides, recipes, configuration and CLI reference, DNS provider list, privacy, and licensing.

## Disclaimer

Herald is an independent project and is not affiliated with, endorsed by, or sponsored by Docker Inc, Tailscale Inc., Traefik Labs, ZeroTier Inc. Any references to these products are solely for the purpose of describing the functionality of this tool, which is designed to enhance the usage of their applications. This tool is provided as-is and is not an official product of any of their respective plaforms. I'm also not a lawyer, so if you represent commercial interests of companies above and have concerns, let's talk.

## Maintainer

nfrastack <code@nfrastack.com>

## Prerequisites and Assumptions

- Access to a DNS provider to create/update DNS records
- Access to one of the Input providers

## Installing

### From Source

Clone this repository and compile with [GoLang 1.27 or later](https://golang.org):

```bash
make build
```

### Precompiled Binaries

Precompiled binaries (`x86_64`, `aarch64` Linux) are available from the [GitHub Releases](https://github.com/nfrastack/herald/releases) page. These binaries are created only for tagged releases.

Run as a systemd service - example units are in [contrib/systemd](contrib/systemd).

### Containers

See [container](container/) for an image that builds and runs in Docker or Podman.

### Distributions

#### NixOS

See [contrib/nixos](contrib/nixos) for installation instructions and a module.

## Configuration

Herald uses a domain-centric configuration model where domains control which input providers can create records and which output providers receive those records. Start here:

```yaml
inputs:
  docker_local:
    type: docker
    api_url: unix:///var/run/docker.sock
    expose_containers: true
    process_existing: true

domains:
  apps:
    name: example.com
    profiles:
      inputs: [docker_local]
      outputs: [cloudflare_dns]

outputs:
  cloudflare_dns:
    type: dns
    provider: cloudflare
    api_token: env://CLOUDFLARE_API_TOKEN
```

The annotated reference is [`contrib/config/herald.yml.example`](contrib/config/herald.yml.example). Everything else - all nine input providers, filters, all 18 DNS providers, file/remote outputs, zone files, the API server, and secrets - is in the **[docs](https://nfrastack.com/herald)**:

- [Quick Start](https://nfrastack.com/herald/guides/quickstart) · [Configuration](https://nfrastack.com/herald/guides/configuration) · [Inputs](https://nfrastack.com/herald/guides/inputs) · [Outputs](https://nfrastack.com/herald/guides/outputs) · [API Server](https://nfrastack.com/herald/guides/api-server)
- [CLI Reference](https://nfrastack.com/herald/reference/cli) · [Config Reference](https://nfrastack.com/herald/reference/config) · [DNS Providers](https://nfrastack.com/herald/reference/dns-providers)

## Support

- [Contact us](mailto:code+herald@nfrastack.com) for implementation rates and custom development.
- Bug reports: [open an issue](issues/new). Feature requests welcome, no timeline guaranteed.
- Community: [Discussions board](../../discussions).
- Updates are best effort, prioritized by active use.

## License

Herald uses an open-core model. The Community Edition is free and open source under AGPL-3.0-or-later. A future Supporter Edition will be licensed under a proprietary commercial license (NSLv1) and unlock advanced features while directly funding ongoing development.

- The [GNU Affero General Public License v3.0 or later](LICENSE) covers the Community Edition (`src/internal/`, `src/cmd/`).
- The proprietary [Nfrastack Supporter License v1 (NSLv1)](LICENSES/LicenseRef-NSLv1.txt) governs the Supported Edition code (`src/supported/`).

Each file carries an SPDX license identifier; the full texts of both licenses are available in the [LICENSES](LICENSES) directory.

The container image packaging (`container/`) is licensed separately under the MIT License - see [container/LICENSE](container/LICENSE). The bundled `herald` binary inside the image is licensed as described above, not under MIT.
