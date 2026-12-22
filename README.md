# 🔍 VulnScope

Asset and vulnerability management: keep an inventory, match services and packages to known vulnerabilities, rank what to fix first and track each fix.

## Features

- **An asset inventory:** import a CSV of hosts with a name, owner, how much each matters (low to critical) and whether it faces the internet. Assets found later by a scan or a package list are added automatically.
- **Discovery on authorized systems only:** `scan` refuses any target that isn't in your scope file before making a single connection, and caps a run at 1,024 addresses. It's a gentle TCP connect scan of 24 common ports that reads each service's greeting, or makes one HEAD request on web ports, to learn the product and version (OpenSSH, nginx, Apache, IIS, vsftpd, ProFTPD, Exim, MariaDB and more). Nothing is sent that could change a service. You can also import Nmap's results (`nmap -sV -oX`), whose older vendor names still match today's NVD names, or type a service in.
- **Packages from the project's own files:** `requirements.txt` (pinned versions), `pip freeze`, `pip list --format=json`, `package-lock.json` (every lockfile version) and `poetry.lock`. Unpinned requirements are listed as not checked, because their real version can't be known from the file.
- **Vulnerability data that works offline:** NVD CVE records (JSON 2.0, with CPE version ranges), OSV advisories for PyPI and npm (with ECOSYSTEM and SEMVER ranges), and CISA's Known Exploited Vulnerabilities catalog. With `--online` it also asks NVD about each product version it found, waiting between calls to stay within NVD's limits (set `NVD_API_KEY` to go faster), and osv.dev about every package in one batch. Results are kept, so later runs work offline.
- **Careful matching:** versions compare the way vendors write them (1.2.10 > 1.2.9, 8.9p1 > 8.9, 2.0.0-rc1 < 2.0.0). NVD ranges with included and excluded bounds, and OSV's introduced, fixed and last-affected events, are all honored. Records that claim every version are skipped as too broad to be evidence. Each finding shows its evidence: what was seen and how, the CPE that matched, the affected versions, and the version that fixes it.
- **Ranked by what to fix first:** the CVSS base score (computed from the vector when only a vector is given), weighed by exposure and how much the asset matters, with known-exploited vulnerabilities, including OSV advisories known through their CVE alias, moved to the top:

| When | Rule |
|---|---|
| Fix now | Known exploited (CISA KEV), or priority 9 and up |
| This week | Priority 7 and up |
| This month | Priority 4 and up |
| Plan | The rest |

  priority = CVSS × exposure (internet 1.0, internal 0.7) × criticality (critical 1.0, high 0.9, medium 0.8, low 0.6), plus 3 if known exploited, at most 10.
- **Remediation tracking:** each finding is open, in progress, fixed or accepted, with a note and a history. Accepting a risk needs a written reason. When a re-scan shows software was upgraded or removed, its findings are marked fixed with the date; if a version comes back, the finding reopens.
- **A report** in Markdown (for email or a ticket) or as a printable HTML page: counts by urgency, then every open finding with the version to upgrade to, then accepted risks with their reasons.
- **A React dashboard** on this computer only: findings by urgency with filters, each one's evidence, fix and history (change its status there), assets and services.
- **A safe practice lab:** `lab` writes an asset list, a scope file, an Nmap result, a requirements file and an npm lock file, plus practice vulnerability records to match them against. The records use the made-up year 2099 and say they aren't real, so the lab implies nothing about real software.

## Run it

Works on Windows, macOS and Linux with Python 3.10 or newer; nothing to install.

```
python -m vulnscope lab C:\VulnLab
python -m vulnscope assets C:\VulnLab\assets.csv
python -m vulnscope nmap C:\VulnLab\lab-nmap.xml
python -m vulnscope packages 10.0.0.10 C:\VulnLab\requirements.txt
python -m vulnscope packages 10.0.0.10 C:\VulnLab\package-lock.json
python -m vulnscope load nvd C:\VulnLab\lab-nvd.json
python -m vulnscope load kev C:\VulnLab\lab-kev.json
python -m vulnscope load osv C:\VulnLab\osv
python -m vulnscope match
python -m vulnscope findings
python -m vulnscope status 2 in-progress --note "ticket 42, Sunday night"
python -m vulnscope report --html --out report.html
python -m vulnscope serve                                   # http://127.0.0.1:8770
```

For real systems: list what you may scan in a scope file, one address or network per line, then run `python -m vulnscope scan 192.168.1.0/24 --scope scope.txt`. Download CISA's catalog (`known_exploited_vulnerabilities.json`) and `load kev` it, then run `match --online`. Every command takes `--db FILE` (default `vulnscope.db`). `match` exits 2 when something needs fixing now, and `scan` exits 3 when a target is out of scope. Tests: `python -m unittest discover tests`. To rebuild the dashboard: `npm install` then `npm run build`.

## Built with

Python (standard library: `socket`, `ssl`, `xml.etree`, `sqlite3`, `urllib`, `http.server`), SQLite, NVD, OSV and CISA KEV data, React, esbuild

## Responsible use

Built for learning and defense. Scan only systems you own or have written permission to test, and list them in the scope file; VulnScope won't scan anything else. A match is a lead to confirm with the vendor's advisory, not proof, because distributions often fix a vulnerability without changing the version number.

## Credits

Built with help from AI coding tools; every feature is reviewed and tested before it ships.

## License

MIT. See [LICENSE](LICENSE).
