# Answers of the feeds

Real answers, fetched on 2026-12-31, made smaller by hand:

- `osv-querybatch.json`: complete. The queries were next 15.0.0 (npm), laravel/framework 8.0.0
  (Packagist), django 3.2.0 (PyPI) and left-pad 1.3.0 (npm, without vulnerabilities), in this order.
- `osv-page1.json`: linux 5.15.0-25.25 (Ubuntu:22.04:LTS) with a `next_page_token`, and next 15.0.0
  without one. `osv-page2.json` is the answer for that token. Only a few IDs are kept in each; the
  token of page 2 is removed, in reality there were more pages.
- `osv-vuln-*.json`: long `versions` lists are cut, in the Ubuntu record also `affected`.
  `GHSA-9qr9-h5gf-34mp` has no `aliases`: its CVE-2025-55182 is only in the text and the links.
  `DRUPAL-CONTRIB-2024-004` is withdrawn. `GHSA-53qw-q765-4fww` and `PYSEC-2022-1` are one problem.
- `kev.json`: 5 of 1882 entries, `count` is changed to fit.
- `epss.json`: complete, for CVE-2025-29927, CVE-2021-44228 and CVE-2099-99999, which is unknown.
- `eol-*.json`: the 12 newest releases of every product.
- `npm-next.json`, `pypi-django-4.2.16.json`, `packagist-laravel-framework.json`: most fields and
  versions are removed. The real answer for next has 31 MB.
- `github-releases-cli.json`: the 2 newest releases of cli/cli, fetched on 2027-01-01; most fields and
  the assets are removed, the texts are cut. It shows the format, ours has the same.
- `github-releases-serverqalqon.json`: complete answer for our own repository on 2027-01-01, still empty.
- `ripe-*.json`: complete answers of stat.ripe.net on 2027-01-01 about 193.0.6.139, an address of the
  RIPE NCC itself. `ripe-geo.json` is about its IPv6 address, because that one has a city, and
  `ripe-geo-unknown.json` about 1.1.1.1, whose country is "?".
- `shodan-*.json`: answers of internetdb.shodan.io on 2027-01-02 about addresses that were guessing SSH
  passwords, and about a Tor exit. The address and the names are replaced, only 3 vulnerabilities are
  kept. `shodan-unknown.json` comes with the status 404.
- `goproxy-toml-info.json`, `rubygems-rack.json`, `osv-querybatch-go-ruby.json`: answers on 2027-01-02.
- `wordpress-*.json`, `osv-query-wordpress-mystickyelements.json`: answers of api.wordpress.org
  and OSV on 2027-01-02. `missing` is a premium plugin (gravityforms), `closed` is display-widgets,
  both came with status 404. Authors, contributors, reviews and descriptive
  sections are removed (also the authors in `rubygems-rack.json`).
