The Helm chart writes `config.kubernetes.namespaces` as the YAML list dnsweaver expects. Before, any namespace filter set there stopped startup. A list and a comma-separated string both work.
