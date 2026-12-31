# Disclosure Kit

![Disclosure Kit](assets/social-preview.png)

**Find it. Prove it. Report it properly.**

I kept rewriting the same finding for every platform, and triagers kept asking for the one detail I forgot. Disclosure Kit is the local-first workspace I wanted: write a confirmed bug once, check the proof, redact the secrets, export it in the format each platform expects.

Live demo: https://solohackerzorg.github.io/disclosure-kit/

## What it does

- Finding workspace with control versus bypass proof, scope record, duplicate-check log and timeline
- 20 templates with honest do-not-report warnings, CWE and Bugcrowd VRT mapping
- Report readiness score with exact missing pieces
- CVSS 3.1 scoring, CVSS 4.0 vector validation and MacroVector
- Redaction gate for JWTs, cloud keys, tokens, cookies, Authorization headers, passwords and emails
- Evidence desk: screenshot blur in your browser, download the redacted PNG
- Exports for Bugcrowd, HackerOne, NASA VDP, MSRC, Intigriti, YesWeHack, email and Markdown
- JSON export with private notes excluded, print to PDF
- Midnight theme, paper theme, works offline after first load, no account

## Privacy, plainly

Findings and screenshots stay in your browser. Disclosure Kit does not upload evidence, does not auto-submit reports, and does not promise acceptance, bounty, severity or a recognition letter. Platforms decide those. You submit manually after reading the export like a stranger would.

Authorized testing only. Use your own accounts, stay in scope, and never use or test a credential you found. Report its location and type, redacted.

## Run locally

```bash
npm test
python3 -m http.server 8000 --directory docs
```

Then open http://localhost:8000

## Roadmap

Screenshot annotation tools, evidence pack zip with hashes, Burp and HAR import, DOCX export, Python CLI, more templates. See the plan in the repository history and open an issue with a template you need.

## License

MIT. Built by Muhammad Naseer.
