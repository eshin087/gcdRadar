# gcdRadar daily preview

Open [the homepage](http://127.0.0.1:5248/). The main navigation opens local copies of the original pages on port 5251. The logo returns to port 5248. Only the local homepage has the new review queue. Each origin has independent local settings.

With the snapshot in place, run these commands from the project root to build, check and serve the homepage. Use Python 3 and Node. On first import, add `--refresh` to the Python command to fetch the government CSVs. Reload the browser after rebuilding.

```powershell
python preview/daily/import_registries.py
node --import tsx preview/daily/build.mjs
node preview/daily/check.mjs
node preview/daily/serve.mjs
```

In a second terminal, prepare the original routes and start the local Next.js server. Stage only while that server is stopped. This creates an isolated copy in `out/site-preview` with local fonts, analytics disabled, a return link to the preview and extra space for long numbers on Trends.

```powershell
node preview/daily/stage.mjs
Set-Location out/site-preview
node ../../node_modules/next/dist/bin/next dev --webpack --hostname 127.0.0.1 --port 5251
```

The standalone file `out/daily/index.html` includes the homepage data, fonts and application code. When opened directly from disk its navigation goes to the published site. The six original sections retain their existing data and refresh behavior when served locally.

The generated output and source snapshot are ignored by Git. To reconstruct the snapshot, use the [gcdRadar data directory at the pinned revision](https://github.com/eshin087/gcdRadar/tree/aef9e68e0c82dfc7bd1963230a1cb631c0099e53/data). Copy the incidents, stats and briefings directories into `out/preview-snapshot`. Save runs.json there as sweep.json. The date labels, three advisory examples and regression checks are specific to December 11, 2026.

The preview reuses the catalog, chronology, stack matcher and globe. It combines two F5 reports and expands the abbreviated lists of critical CVEs locally. Only the three sample advisories have configuration-specific rules. Other watch entries need manual verification. The alert preview has no delivery or account service. The industry study percentages and incident review candidates measure different things. Neither dataset can establish worldwide counts of breaches caused by AI.

## Breach trends

The homepage opens with the [Identity Theft Resource Center](https://www.idtheftcenter.org/podcast/weekly-breach-breakdown-q3-2026-data-breaches/) series, which tracks publicly reported U.S. compromises. The [Privacy Rights Clearinghouse](https://privacyrights.org/resources-tools/reports/2026-midyear-data-breach-report) groups government filings about the same breach into one event. Each series retains its own definition, dates and release. Keep the sources separate because events can overlap. The comparison drawer offers both the latest published periods and January through June for all six sources. ITRC figures use the original midyear and September publications for each year. The 2025 revision is linked in the report view.

`python preview/daily/import_registries.py --refresh` downloads the [California](https://oag.ca.gov/privacy/databreach/list) and [Washington](https://data.wa.gov/Consumer-Protection/Data-Breach-Notifications-Affecting-Washington-Res/sb4j-ca4h) public notice files and the [UK ICO](https://cy.ico.org.uk/action-weve-taken/complaints-and-concerns-data-sets/data-security-incident-trends/) release through Q3 2026. The script validates the files before replacing the cache. Without that flag it uses `ca.csv`, `wa.csv` and `uk.csv` from `out/preview-snapshot`. It writes the normalized records, UK quarterly aggregates, source URLs and SHA-256 hashes to `registries.json` in the same ignored directory. UK totals count each BI reference once across repeated rows. Washington uses notice IDs. California lacks a notice ID, so only identical rows are collapsed.

The date limit comes from `sweep.json`. The government data uses completed months or quarters. The source files may later include corrections to earlier periods. Review any change against the source before updating the pinned counts in `check.mjs`. New UK releases require a new CSV link and quarter check. National reports in `coverage.js`, the IBM study in `signals.js` and the reviewed cases are manually sourced. Refreshing the CSV files alone leaves these unchanged. No background job runs in this local preview.

The [Have I Been Pwned](https://haveibeenpwned.com/PwnedWebsites) series counts distinct verified records using the existing site exclusions. [Breach date and date added](https://haveibeenpwned.com/API/v3#BreachModel) answer different questions. A record added in December can change the October breach total. Yearly comparisons use the same completed months in every year. Monthly comparisons cover the last twelve completed UTC months. Where available the comparison for the first bar uses a preceding period outside the chart.

The review in `breaches.mjs` links published evidence to specific HIBP identifiers. The two roles can overlap. Unreviewed cases stay unknown. An AI service provider experiencing a breach is insufficient to infer attacker use of AI or exposure of prompts or generated content. The CutiesAI listing has inconsistent dates in its description and structured data. The record displays this caveat and uses the structured date. The sample is incomplete and cannot measure AI attribution rates.

`case-review.js` combines selected company and investigator disclosures with the HIBP review, dated by publication or catalog listing. Link multiple disclosures about the same event on one record. The case list illustrates two types of AI involvement. Its counts are independent of the selected series. The [IBM study](https://newsroom.ibm.com/2026-07-29-ibm-study-one-in-four-malicious-breaches-are-ai-enabled%2C-costing-companies-6-million-on-average) covers different organizations and dates. Applying its percentages to registry totals would give an unsupported estimate.

The integrated design also reuses the site's wordmark, Inter typography, score meters, block digits, news ranking and WebGL radar. The local build reads three additional files under `out/preview-snapshot`. They are `inter.woff2` and `inter-license.txt` from [Fontsource Inter 5.2.5](https://cdn.jsdelivr.net/npm/@fontsource-variable/inter@5.2.5/), plus `internet.json`, the [public globe feed](https://gcd-ai-radar-internet.eshin087.workers.dev/v1/internet) captured at 23:33 UTC on December 11. The globe replays that capture and credits Cloudflare Radar under CC BY-NC 4.0. The feed changes over time, so a fresh download will show different events.
