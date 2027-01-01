<<<<<<< HEAD
# Xvenom
Xvenom is a Python tool for assessing cross-site scripting (XSS) in web applications. It uses Chromium to verify JavaScript execution and saves evidence for each confirmed finding. #Xvenom #XSS #WebSecurity #AppSec #Python
=======
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.png">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/banner-light.png">
    <img alt="xvenom: reflected XSS, proven in Chromium" src=".github/assets/banner-light.png" width="100%">
  </picture>
</p>

<h3 align="center">Browser-confirmed reflected XSS assessment for bug bounty hunters</h3>

<p align="center">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-84cc16?style=flat-square">
  <img alt="Platforms: Linux, macOS, Windows" src="https://img.shields.io/badge/platform-linux%20%7C%20macos%20%7C%20windows-4b5563?style=flat-square">
  <img alt="Version 0.1.4" src="https://img.shields.io/badge/version-0.1.4-22c55e?style=flat-square">
  <img alt="Confirmed in Chromium" src="https://img.shields.io/badge/confirmed%20in-Chromium-4285F4?style=flat-square&logo=googlechrome&logoColor=white">
</p>

<p align="center">
  <a href="#installation"><b>Installation</b></a> ·
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#how-it-works"><b>How it works</b></a> ·
  <a href="#results"><b>Results</b></a> ·
  <a href="#commands"><b>Commands</b></a> ·
  <a href="#credits"><b>Credits</b></a>
</p>

<p align="center">
  Created by <a href="https://github.com/Lawliet0-labs"><b>lawliet</b></a> ·
  <a href="https://github.com/Lawliet0-labs">GitHub</a> ·
  <a href="https://www.linkedin.com/in/ashwnthh">LinkedIn</a>
</p>

---

xvenom reports **VULNERABLE** only when headless Chromium runs the exact test case it sent. Each payload
carries a unique number, and a hit counts only when `alert`, `confirm`, `prompt` or `print` fires with
*that* number on the target's origin. A reflected string, an intact payload or a WAF bypass is never
reported as a vulnerability on its own.

> [!WARNING]
> **Authorized use only.** xvenom sends attack payloads to the targets you give it and loads the
> responses in a browser. Scan only assets you own or that a bug bounty program or written agreement
> puts in scope for you, and respect the program's rules (rate limits, excluded classes).

## Features

| Feature | What you get |
|:---|:---|
| 🧪 **Proof, not guesses** | VULNERABLE means Chromium fired this test case's own token. Everything weaker is labelled for what it is: LEAD, BLOCKED or NOT VULNERABLE. |
| ⚡ **Live results** | The vulnerable link and payload print in green the moment a parameter is confirmed, and are saved to `vulnerable.txt` at the same time. |
| 🎯 **Context-aware payloads** | A character check and its own HTML and JavaScript parsers find where your input lands, so only payloads that can work there are sent. |
| 📦 **Bring your own payloads** | Any payload file, tried first on every parameter, plus 43 built-in test cases and about 2,500 bundled payloads. |
| 🔗 **Delivery check** | Each finding is replayed from another site (a link or an auto-submit form), the way a real victim would receive it. |
| 🧾 **Evidence per finding** | PoC URL, curl command, auto-submit `poc.html` for POST, the raw request, the response with the line number, and a screenshot. |
| 🛡️ **Scope-locked and polite** | Every request, redirect and browser navigation is checked against your scope. 10 requests per second per host by default, with back-off on 429 and 503. |
| 🧵 **Background jobs** | Press `b` to keep a scan running after the terminal closes, then resume, retest or export it later. |
| 🖥️ **Menu or CLI** | Type `xvenom` for a guided menu that asks three questions, or script it with plain commands. |

### What it covers (v0.1)

**Tested:** reflected XSS in query, form (`application/x-www-form-urlencoded`) and JSON body parameters,
rendered in server-generated HTML and confirmed in Chromium.

**Not tested:** stored XSS, DOM XSS (client-side sources and sinks), headers, cookies and path segments as
injection points, multipart bodies, and XSS in other browsers. Every report states this in its header, so
"no findings" is never read as "no XSS".

## How it works

```mermaid
flowchart LR
    A(Probe) --> B(Context) --> C(Test cases) --> D(Chromium) --> E(Delivery) --> F(Evidence)
    classDef step stroke:#84cc16,stroke-width:2px
    classDef done stroke:#22c55e,stroke-width:3px
    class A,B,C,D,E step
    class F done
```

1. **Probe:** each parameter gets a harmless marker to find whether and where it comes back.
2. **Context:** a character check (including `%3C` double decoding) records which characters come back
   raw, encoded or stripped, and xvenom's HTML5 tokenizer and JavaScript lexer classify each reflection:
   text, attribute, URL, script string, comment and so on.
3. **Test cases:** only payloads that can work in that context, with the characters they need, are sent.
   Your files run first.
4. **Chromium:** an intact payload is loaded in headless Chromium only when the parser puts it in a
   position that runs. It is confirmed when `alert`, `confirm`, `prompt` or `print` fires with its token.
5. **Delivery:** the token must fire a second time before anything is reported: replayed from a page on
   another site (the delivery check) or from a fresh reload.
6. **Evidence:** the link and payload go to `vulnerable.txt` at once. The report gets the full finding.

## Installation

You need **Python 3.11 or newer**, **git** (or the ZIP from the green **Code** button), and about 330 MB of
disk space for the headless Chromium that xvenom downloads once. It takes about 5 minutes.

### Linux (Kali, Debian, Ubuntu)

```bash
sudo apt install -y pipx git && pipx ensurepath
```

Open a **new terminal**, then:

```bash
git clone https://github.com/Lawliet0-labs/xvenom.git && cd xvenom
pipx install . && xvenom setup --with-deps && xvenom selftest
```

`--with-deps` also installs Chromium's system libraries and asks for your sudo password.

### macOS

```bash
brew install pipx && pipx ensurepath
```

Open a **new terminal**, then:

```bash
git clone https://github.com/Lawliet0-labs/xvenom.git && cd xvenom
pipx install . && xvenom setup && xvenom selftest
```

### Windows (PowerShell)

```powershell
python -m pip install --user pipx
python -m pipx ensurepath
```

Open a **new terminal**, then:

```powershell
git clone https://github.com/Lawliet0-labs/xvenom.git; cd xvenom
python -m pipx install .
xvenom setup
xvenom selftest
```

### Check that it works

`xvenom selftest` starts a deliberately vulnerable lab on `127.0.0.1` (nothing leaves your machine), scans
it and checks every result. It takes a couple of minutes and must end with:

```text
GATE PASSED 36/36
```

You're done. Type `xvenom` to open the menu. The first real scan shows an authorized-use notice once;
accept it to continue.

<details>
<summary><b>Python older than 3.11?</b></summary>

<br>

Check with `python --version` (`python3 --version` on macOS and Linux).

| System | How to get 3.11+ |
|---|---|
| Windows | `winget install Python.Python.3.12`, or the installer from [python.org](https://www.python.org/downloads/) with **"Add python.exe to PATH"** ticked |
| macOS | `brew install python@3.12` |
| Ubuntu 24.04+, Debian 13+, Fedora, Kali | already 3.11+ |
| Ubuntu 22.04 (ships 3.10) | `sudo apt install python3.11 python3.11-venv`, then `pipx install --python python3.11 .` |

</details>

<details>
<summary><b>Update</b></summary>

<br>

From inside the `xvenom` folder (with a ZIP download, replace the folder with the new one instead of
`git pull`):

```bash
git pull && pipx install --force . && xvenom setup
```

On Windows use `python -m pipx install --force .`. `xvenom --version` shows the installed version. Your
jobs, evidence, programs and saved payloads in `~/.xvenom` are kept.

</details>

<details>
<summary><b>Uninstall</b></summary>

<br>

```bash
pipx uninstall xvenom
```

Optionally delete `~/.xvenom` (jobs and evidence) and the Chromium download, which Playwright keeps in
`%LOCALAPPDATA%\ms-playwright` (Windows), `~/Library/Caches/ms-playwright` (macOS) or
`~/.cache/ms-playwright` (Linux). Other Playwright tools share that folder.

</details>

<details>
<summary><b>Troubleshooting</b></summary>

<br>

| Problem | Fix |
|---|---|
| `xvenom` or `pipx`: command not found | Run `pipx ensurepath` (Windows: `python -m pipx ensurepath`) and open a **new** terminal. |
| `... requires a different Python` during install | pipx picked an older Python: `pipx install --python python3.11 .` |
| `could not start headless Chromium` | Run `xvenom setup`. On Linux: `xvenom setup --with-deps`. |
| Chromium download fails behind a proxy | Set `HTTPS_PROXY=http://host:port` in the terminal, then `xvenom setup` again. |
| Windows: xvenom lands in the wrong Python | Several Pythons are installed. Use `python -m pip` / `python -m pipx` (or `py -3.12 -m pipx`), not bare `pip`. |
| `selftest` fails | Run `xvenom selftest` again without `-q` and send the output, plus `xvenom logs`. |
| The menu crashed | The traceback is in `~/.xvenom/crash.log`: send it with your report. |

</details>

> [!TIP]
> Prefer containers? The [Docker](#docker) image includes Python and Chromium.

## Quick start

```bash
xvenom
```

Typing `xvenom` alone opens the interactive menu: numbered guided flows, and any command can be typed
directly at the prompt. A new scan asks only three things:

1. **Target:** a single URL, a file of URLs, or a raw request file.
2. **Custom payload file** (optional), e.g. `/tmp/xss.txt`. It is checked on the spot and its payloads are
   tried first on every parameter. Press Enter for the default payloads.
3. **File to save VULNERABLE links to** (optional), e.g. `vulns.txt`. Press Enter for the job folder only.

A wrong path is asked again instead of ending the flow. The menu scans the target hosts only, without a
session cookie. For a scope file or a logged-in scan, use the command line or a saved
[program](#scope).

Or go straight to the command line:

```bash
xvenom scan "https://shop.example.com/search?q=shoes&page=1"
xvenom scan -l urls.txt --scope scope.txt -o vulns.txt
xvenom scan -r request.http --cookie "session=..."
```

Results stream per parameter. When one is VULNERABLE, the link to open and the payload appear in green
right under it, the moment it is confirmed:

```text
[+] 10:25:44  VULNERABLE     https://shop.example.com/search?q=  ‹q›  R-HTML-TAG-001 · delivery: link  [a574-1]
      ↳ link     https://shop.example.com/search?q=%3Cimg%20src%3Dx%20onerror%3Dalert%2869180%29%3E
        payload  <img src=x onerror=alert(69180)>
[-] 10:25:46  NOT VULNERABLE https://shop.example.com/search?page=  ‹page›  not reflected
```

- **`vulnerable.txt`:** every VULNERABLE link and payload is appended to
  `~/.xvenom/jobs/<job>/vulnerable.txt` as soon as it is found (the path is shown when the scan starts),
  so you can open it mid-scan. It holds links and payloads only: no cookies or `Authorization` headers.
  POST findings give the request and an auto-submit `poc.html` instead of a link.
- **`-o vulns.txt`:** also appends the same entries to a file of your choice, so several scans can share one
  file.
- **`b` / `c`:** press `b` to send the scan to the background (it keeps running after the terminal closes)
  or `c` to cancel. A bell and a desktop notification fire at the end, and the report lists the links again.

Want to try it safely first? `xvenom lab` serves the vulnerable lab on `127.0.0.1` for manual testing.

## Results

| Label | Meaning |
|---|---|
| 🟢 **VULNERABLE** | Chromium ran this test case's token, and a page on another site can deliver it (link or auto-submit form). |
| 🟠 **LEAD** | Runs but is not deliverable cross-site (self-XSS, CSRF token, strict JSON Content-Type), or the payload arrived intact in a runnable position but did not fire (CSP, sandbox). Needs a manual look. |
| ⚪ **BLOCKED** | A WAF or filter answered differently to the payloads (403, reset, block page). Not tested further. |
| ⚪ **ERROR** | The parameter could not be tested (timeout, out-of-scope redirect, ...). |
| 🔴 **NOT VULNERABLE** | None of the test cases that fit this reflection ran in Chromium. Only what was tested: see the footnote in every report. |

Each parameter also keeps the per-test-case conclusion: `NOT REFLECTED`, `INPUT REFLECTED`,
`PAYLOAD INTACT`, `BLOCKED` or `CONFIRMED`.

A VULNERABLE finding includes the XSS type, CWE-79, what was demonstrated and what was not tested, how the
application handled the input, a remediation specific to the context, and reproduction steps (PoC URL,
curl, an auto-submit HTML page for POST) with evidence: `request.http`, `response.html` with the line
number, and `screenshot.png`.

```bash
xvenom results                      # results of the latest job, grouped by domain
xvenom show 3f2a-1                  # one finding in full
xvenom export 3f2a --md -o report.md
xvenom retest 3f2a-1                # re-send the same test case to check a fix
```

Exports also come as `--json` and `--jsonl`. Cookies, `Authorization`, API keys and CSRF tokens are
redacted unless you pass `--no-redact`.

## Commands

| Command | What it does |
|---|---|
| `xvenom` | Interactive menu |
| `xvenom scan <url>` · `-l urls.txt` · `-r request.http` | Scan one URL, a list of URLs, or a raw request from Burp or Caido |
| `xvenom status [job] [--live]` | Progress of a job; `--live` re-opens the live view |
| `xvenom jobs` | List jobs |
| `xvenom results [job]` | Results grouped by domain |
| `xvenom show <finding>` | Full finding: delivery, evidence, remediation, reproduction |
| `xvenom retest <finding>` | Re-run a finding's test case to check a fix |
| `xvenom export [job] --md\|--json\|--jsonl` | Write a report (secrets redacted) |
| `xvenom cancel` · `resume` · `logs` | Job control; `resume` skips parameters already tested |
| `xvenom payloads list\|validate\|add` | Payload sources, check a file, save a file for every scan |
| `xvenom program list\|create\|use\|show` | Program profiles: scope, headers, cookies, rate |
| `xvenom setup` | Download and check the Chromium build xvenom uses |
| `xvenom lab` · `selftest` | Local vulnerable lab · release gate |

`xvenom <command> --help` lists every option. Useful `scan` flags: `--rate`, `--proxy`, `-H`,
`--payloads`, `--fast`, `--all`, `--exhaustive`, `--bg`, `-o`.

## Scope

Every request, redirect hop and browser navigation is checked against the scope. Anything outside is
dropped and logged, never sent. Without a scope file, the hosts of the given targets are the scope.

```bash
xvenom scan -l urls.txt --scope examples/scope.txt
```

See [examples/scope.txt](examples/scope.txt) and [examples/scope.yml](examples/scope.yml). For a program
you test often, save scope, headers, cookies and rate once, and the menu applies it too:

```bash
xvenom program create acme --scope scope.txt -H "X-Bug-Bounty: yourhandle" --rate 5
xvenom program use acme
```

## Payloads

Test cases run in this order:

1. **Your files:** the menu's payload file, `--payloads FILE` (repeatable) and anything saved with
   `xvenom payloads add FILE`. They go first, so a vulnerable parameter is confirmed with your payload
   when one of yours fits.
2. **43 built-in test cases** ([builtin.yml](src/xvenom/data/builtin.yml)), each with an ID like
   `R-ATTR-DQ-004` and written for one reflection context.
3. **The bundled default list** [xss.txt](src/xvenom/data/payloads/xss.txt) (about 2,500 unique
   payloads). `--fast` skips it.

Payloads with no `alert`/`confirm`/`prompt`/`print` call (nothing to prove execution) run after all of the
above. `xsspollygots.txt` is bundled too and opt-in: `--payloads xsspollygots`. `--payloads-only` runs only
the files you name.

Payload files have no restrictions on content. Plain text is one payload per line; YAML uses the built-in
schema (see [examples/payloads.yml](examples/payloads.yml)).

```bash
xvenom payloads validate my-payloads.txt
```

<details>
<summary><b>How xvenom keeps custom payloads low-noise</b></summary>

<br>

- A payload that calls `alert`, `confirm`, `prompt` or `print` is rewritten so the call carries its own
  token, keeping the function name and the encoding (`alert&#x28;1&#x29;` becomes
  `alert&#x28;<token>&#x29;`). Payloads with no such call can reach `PAYLOAD INTACT` at most.
- Each payload is matched to the contexts it can work in, and sent only where the characters it needs
  come back unencoded. Use `--all` to send every test case to every reflection.
- An intact payload is loaded in Chromium only when the HTML/JS parser puts it in a position that runs
  (a handler, a script block, a `javascript:` URL, `srcdoc`), so text-only reflections cost no browser time.
- Testing a parameter stops at the first confirmed test case (`--exhaustive` keeps going), after three CSP
  blocks in a row, or after 25 blocked requests in a row.
- Payloads identical to one already loaded are dropped.

</details>

## Delivery and the victim's session

For every confirmed finding, xvenom loads it again from a page on a different site, as a victim would: a
link for GET, an auto-submit form for POST, and `text/plain` for a JSON body. CSRF-looking parameters are
dropped. The Delivery line says what was observed: `link`, `cross-site form`, `not deliverable` (with the
reason) or `not tested`. When the request needs cookies, the Victim session line says whether a
`SameSite=Lax` session cookie would travel with that delivery.

## Jobs

Every scan is a job in `~/.xvenom/jobs/<id>/` (set `XVENOM_HOME` to move it). `xvenom jobs`,
`status [--live]`, `logs`, `cancel` and `resume` manage them.

## Safety

- 10 requests per second per host by default (`--rate`), shared with the browser. xvenom backs off on 429
  and 503 and honours `Retry-After`.
- Built-in proof payloads only call `alert`/`confirm`/`prompt`/`print` with a number.
- POST requests are sent as given. If an endpoint stores what it receives (comments, profiles), the test
  values are stored too: scan such endpoints only where the program allows it. Stored-XSS testing with a
  cleanup log is not part of v0.1.
- Evidence, job files, program profiles and settings are written readable by the owner only (POSIX
  permissions; on Windows they inherit your user folder's access rules).

## Docker

No Python or Chromium setup needed: the image has both. From inside the xvenom folder:

```bash
docker build -t xvenom .
docker run --rm xvenom selftest -q
docker run --rm -it -v xvenom-data:/data xvenom scan --fg -y "https://shop.example.com/search?q=1"
```

`--fg` runs the scan inside the container (there is no terminal to come back to for background jobs).
Jobs and evidence go to the `xvenom-data` volume; read them with
`docker run --rm -it -v xvenom-data:/data xvenom results`.

## Development

Editable install with the test tools, in a virtual environment:

```bash
python -m pip install -e ".[dev]"
xvenom setup
ruff check src tests
mypy src
pytest -m "not browser"
pytest -m browser
```

The `browser` test runs the release gate: every vulnerable lab endpoint must be CONFIRMED and no safe
endpoint may reach CONFIRMED or PAYLOAD INTACT. CI runs lint and types, the tests on Linux, macOS and
Windows with Python 3.11 to 3.13, and the release gate.

The README banner is generated from [.github/assets/banner.html](.github/assets/banner.html):
`python .github/assets/render_banner.py` re-renders both themes.

## Credits

<table>
  <tr>
    <td align="center" width="170">
      <a href="https://github.com/Lawliet0-labs">
        <img src="https://github.com/Lawliet0-labs.png?size=200" width="100" alt="lawliet"><br>
        <b>lawliet</b>
      </a><br>
      <sub>Creator</sub>
    </td>
    <td>
      xvenom is created by <b>lawliet</b>. Questions, ideas and bug reports are welcome.<br><br>
      <a href="https://github.com/Lawliet0-labs"><img alt="GitHub: Lawliet0-labs" src="https://img.shields.io/badge/GitHub-Lawliet0--labs-181717?style=for-the-badge&logo=github&logoColor=white"></a>
      <a href="https://www.linkedin.com/in/ashwnthh"><img alt="LinkedIn: ashwnthh" src="https://img.shields.io/badge/LinkedIn-ashwnthh-0A66C2?style=for-the-badge"></a>
    </td>
  </tr>
</table>

**Built with** [Playwright](https://playwright.dev/python/) (headless Chromium),
[HTTPX](https://www.python-httpx.org/), [Typer](https://typer.tiangolo.com/),
[Rich](https://github.com/Textualize/rich), [prompt_toolkit](https://github.com/prompt-toolkit/python-prompt-toolkit),
[Pydantic](https://docs.pydantic.dev/) and [PyYAML](https://pyyaml.org/). Banner set in
[Inter](https://rsms.me/inter/) and [JetBrains Mono](https://www.jetbrains.com/lp/mono/) (SIL Open Font License).

## License

MIT, see [LICENSE](LICENSE).

---

<p align="center">
  <sub>Made for bug bounty hunters by <a href="https://github.com/Lawliet0-labs">lawliet</a>.
  If xvenom helps you land a bug, leave a ⭐</sub>
</p>
>>>>>>> 7cfa81b (Add project files)
