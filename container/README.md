# nfrastack/herald (container)
Container packaging for Herald - automated DNS records configured entirely through environment variables.

This image wraps the [Herald](https://github.com/nfrastack/herald) binary for container use. Set `DOMAIN_01_*` style environment variables and a `herald.yml` is generated and run automatically - polling Docker, Traefik, or Caddy and writing upstream to Cloudflare DNS - or set `HERALD_SETUP_TYPE=manual` and mount your own configuration file for advanced setups.

The complete environment variable reference lives at [nfrastack.com/herald/container](https://nfrastack.com/herald/container).

## Documentation

Full documentation lives at [nfrastack.com/herald](https://nfrastack.com/herald) containing guides, CLI reference, configuration reference, DNS providers, and licensing.

## License

The container image - its packaging, runtime scripts and configuration - is licensed under the MIT License.

The bundled `herald` binary is licensed separately from the packaging: the Community Edition under the GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later), and the Supported Edition code (`src/supported/`) under the proprietary Nfrastack Supporter License v1 (NSLv1). See [LICENSE](../LICENSE) and [`LICENSES/`](../LICENSES).

## Copyright

Copyright (C) 2026 [Nfrastack](https://nfrastack.com)
