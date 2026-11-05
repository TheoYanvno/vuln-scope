# 🔍 VulnScope

Asset and vulnerability management: keep an inventory, match services to known CVEs and rank what to fix first.

**Status:** in planning. Code is on the way.

## Planned features

- Import an asset list and run discovery only on authorized systems
- Record host, port, service, version and scan time
- Enrich likely matches with CVE data from the NVD
- Rank findings by severity plus asset context, showing the evidence for each match
- Track remediation and generate a report

## Built with

Python, Nmap (authorized scanning only), NVD CVE data, FastAPI, PostgreSQL

## Responsible use

Built for learning and defense. Run it only on systems, networks and accounts you own or are authorized to test.

## Credits

Built with help from AI coding tools; every feature is reviewed and tested before it ships.

## License

MIT. See [LICENSE](LICENSE).
