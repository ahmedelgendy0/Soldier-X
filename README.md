![Soldier-X](docs/images/banner.jpg)

# Soldier-X

**A threat intelligence feed monitor in a single PowerShell script.**

![PowerShell 5.1 | 7+](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE)
![Platform: Windows](https://img.shields.io/badge/Platform-Windows-0078D6)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-orange)
![License: MIT](https://img.shields.io/badge/License-MIT-green)

Soldier-X reads 45 security RSS/Atom feeds, keeps the articles that matter, tags them with
MITRE ATT&CK techniques and CVE IDs, checks those CVEs against the CISA Known Exploited
Vulnerabilities (KEV) catalog, and writes an interactive HTML report plus a CSV to your Desktop.

No modules to install and no API keys.

![Dashboard](docs/images/dashboard-dark.png)

## Quick start

1. Download the repository: **Code > Download ZIP**, then extract it. Or clone it:

   ```powershell
   git clone https://github.com/ahmedelgendy0/Soldier-X.git
   ```

2. Open PowerShell in the project folder and allow scripts **for this window only**:

   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction SilentlyContinue
   ```

3. Run it:

   ```powershell
   .\Soldier-X.ps1
   ```

4. Answer two questions: how many days back to search (1-365, Enter = 7), and whether to load a
   previous Soldier-X CSV so you skip articles you already have. The report then opens in your browser.

### "Running scripts is disabled on this system"

Windows blocks the script before its first line runs, so step 2 must be typed in the console first.
`-Scope Process` applies only to the current PowerShell window and is gone when you close it.

You can also do both steps in one line:

```powershell
powershell -ExecutionPolicy Bypass -File .\Soldier-X.ps1
```

If Windows still warns that the file came from the internet, read the script, then run:

```powershell
Unblock-File .\Soldier-X.ps1
```

On a work computer, Group Policy can override these commands. Ask your administrator in that case.

## Features

- **45 feeds**: news, vendor research and government advisories
- **13 scopes**: ransomware, malware, APT, phishing, supply chain, cloud, AI, ICS/OT and more
- **94 MITRE ATT&CK techniques and sub-techniques** mapped across 14 tactics
- **CVE extraction** with a highlight on CVEs listed in CISA KEV
- **NVD tab** that loads recently published CVEs (up to 30 days)
- **De-duplication** against an earlier CSV, with a NEW label on fresh articles
- **Search and filters** by scope, date, status, technique and CVE, with CSV export
- **Feed health view** that shows which feeds failed, were blocked or were empty
- **Analyze buttons** that open ChatGPT, Claude or Gemini with a ready prompt
- **Dark and light themes**

## Screenshots

| MITRE ATT&CK coverage | Vulnerabilities |
| --- | --- |
| ![MITRE](docs/images/mitre-view.png) | ![Vulnerabilities](docs/images/vulnerabilities-view.png) |

| Light theme |
| --- |
| ![Light theme](docs/images/dashboard-light.png) |

## Sample output

- [`samples/sample-report.html`](samples/sample-report.html): download it and open it in a browser
- [`samples/sample-report.csv`](samples/sample-report.csv)

The samples and screenshots were produced by the real script reading **fictional demo feeds**. The
articles, sources and CVE IDs in them are invented.

## How it works

```mermaid
flowchart LR
    A[RSS / Atom feeds] --> B[Date filter]
    B --> C[Keyword, scope, CVE and ATT&CK tagging]
    K[CISA KEV catalog] --> C
    C --> D[De-duplication]
    P[Previous CSV, optional] --> D
    D --> E[CSV]
    D --> F[Interactive HTML report]
```

## Customize

Edit these blocks at the top of `Soldier-X.ps1`:

| Block | Purpose |
| --- | --- |
| `$Feeds` | Add or remove RSS/Atom sources |
| `$KeywordDefs` | Keywords that keep and tag an article |
| `$CategoryDefs` | Scope chips and their colors |
| `$MitreDefs` | Phrases mapped to ATT&CK techniques |

To add a feed:

```powershell
@{ Name = 'My Feed'; Url = 'https://example.com/feed.xml' }
```

## Requirements

- Windows with Windows PowerShell 5.1 or PowerShell 7+
- Internet access

## Privacy

The script downloads the feeds and the KEV catalog directly. The HTML report loads Chart.js from
cdnjs, and contacts NVD when you open the NVD tab. An Analyze button sends the article title and
URL to the AI service you click.

## Limitations

- Tagging is keyword-based, so false positives and misses happen. Verify ATT&CK mappings and CVE
  details against the original article.
- Feeds show only what the publisher keeps in them, so a long window may not return older articles.
- Some publishers block automated requests. Check **Feed health** in the report, and follow each
  publisher's terms.

## Contributing

Issues and pull requests are welcome, especially dead feeds, new sources and better ATT&CK phrases.

## License

[MIT](LICENSE) (c) 2026 Ahmed Elgendy. Articles belong to their publishers.
MITRE ATT&CK is a registered trademark of The MITRE Corporation.
This project is not affiliated with MITRE, CISA, NIST or any listed source.
