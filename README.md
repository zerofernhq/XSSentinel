<div align="center">
  <a href="https://xssentinel.zerofern.com/">
    <img src="xssentinel_core/manifest/assets/thumbanail.png" width="760" alt="XSSentinel by Zerofern">
  </a>

  <h1>XSSentinel</h1>
  <p>Open source Python CLI for reviewing cross-site scripting (XSS) evidence in authorized web application tests.</p>

  <p>
    <strong><a href="https://xssentinel.zerofern.com/">Official website</a></strong> ·
    <strong><a href="https://xssentinel.zerofern.com/en/#demo">Try the terminal</a></strong> ·
    <a href="https://xssentinel.zerofern.com/en/#rilis">Demo &amp; releases</a> ·
    <a href="https://xssentinel.zerofern.com/#demo">Bahasa Indonesia</a>
  </p>

  <p>Linux · Python 3.10+ · Chromium or Chrome · <a href="LICENSE">Apache 2.0</a></p>
</div>

## What counts as evidence?

Imagine searching for “Zerofern” and seeing the same word in a page heading. That tells you the application returned the input. To confirm XSS, you also need evidence that the browser executed code originating from that input.

XSSentinel brings together the response context, browser observations and a structured JSON report so reviewers can explain what happened and what remains uncertain.

## Try a case in your browser

Open the [interactive terminal](https://xssentinel.zerofern.com/en/#demo). No installation is needed for the exercise.

1. Pick `search.test`, `api.test` or `profile.test`.
2. Read the example response and browser observation. Decide whether the evidence confirms XSS.
3. Enter `report` to review the explanation or select **JSON** to save the practice result.

The website uses three simulated cases. It runs entirely in the browser and never sends a request to a practice target. The exercise commands and download format are specific to the website. The Python CLI is a separate program.

## Reading CLI results

| Label | What the result tells you |
| --- | --- |
| `[VALID]` | The browser recorded execution associated with the tested input. Review the evidence and application impact. |
| `[API]` | Input appeared in a data response. Its effect on a rendered page remains unknown. |
| `[RISK]` or `[LOW]` | The response contains a reflection signal. Browser execution remains unconfirmed. |
| `[NO]` | The attempt produced no useful evidence. |
| `[SKIP]` | The check did not complete. Record the gap in coverage. |

A blocked request, missing browser evidence or a partial response can leave a result inconclusive. A DOM pattern is a clue that needs review. It cannot establish the complete flow of user data through an application.

## Project reference

| Resource | Purpose |
| --- | --- |
| [Project overview](https://xssentinel.zerofern.com/en/) | Features and platform requirements |
| [Release history](https://xssentinel.zerofern.com/en/#rilis) | Recent changes and a short recording |
| [Project notes](wiki/Home.md) | Repository documentation |
| [Security policy](SECURITY.md) | Responsible disclosure and data handling |
| [Code of conduct](CODE_OF_CONDUCT.md) | Community participation |

## Responsible use and contributions

Work only on applications you own or have explicit permission to assess. Agree on scope before testing. Treat reports, terminal captures and recordings as sensitive. Remove credentials, session data, private URLs and identifying details before sharing anything.

For documentation fixes or bug reports, include the environment, the expected outcome and a minimal example using synthetic data. Follow the [security policy](SECURITY.md) for issues in XSSentinel itself.

## Maintainers and license

Developed by the [Zerofern community](https://xssentinel.zerofern.com/en/#kontributor). See the [Apache License 2.0](LICENSE) for terms.

[**xssentinel.zerofern.com**](https://xssentinel.zerofern.com/) · [Zerofern](https://zerofern.com/)
