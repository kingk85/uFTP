# Prometheus examples for uFTP

These examples let Prometheus scrape uFTP metrics and evaluate a couple of basic alerts. They assume Prometheus runs on the same machine as uFTP. Adapt the port and file paths to your installation.

## Expose the metrics endpoint

Add these settings to `uftpd.cfg` and restart uFTP:

```ini
HEALTH_PORT = 8080
HEALTH_LISTEN_ADDRESS = 127.0.0.1
```

For the Debian or Ubuntu package, restart with `sudo systemctl restart uftpserver`. For the source-built unit in `contrib/systemd`, use `sudo systemctl restart uftp`.

The endpoint has no authentication. Keep it on the local address unless a firewall restricts access to trusted monitoring hosts. Check it from the uFTP machine:

```bash
curl http://127.0.0.1:8080/metrics
```

## Scrape uFTP

Add this job under the existing `scrape_configs` section in `prometheus.yml`. Use the port configured above. Do not create a second top-level `scrape_configs` key.

```yaml
  - job_name: uftp
    static_configs:
      - targets: ["127.0.0.1:8080"]
```

## Add alert rules

Install `uftp.rules.yml` where Prometheus can read it, then add its path to the existing `rule_files` section in `prometheus.yml`:

```yaml
rule_files:
  - /etc/prometheus/uftp.rules.yml
```

For example:

```bash
sudo install -m 0644 contrib/prometheus/uftp.rules.yml /etc/prometheus/uftp.rules.yml
```

The included rules alert if Prometheus cannot scrape uFTP for two minutes or if the TLS certificate is within 30 days of expiry. They appear in Prometheus as pending or firing alerts. Sending notifications requires a configured Alertmanager and receiver, such as email or an incident service. Prometheus rules alone do not send messages.

Validate the files and reload Prometheus:

```bash
sudo promtool check rules /etc/prometheus/uftp.rules.yml
sudo promtool check config /etc/prometheus/prometheus.yml
sudo systemctl reload prometheus
```

The Alertmanager and notification receiver are deliberately not configured here because they depend on where you want to receive alerts and on credentials that must stay private.
