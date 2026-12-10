# ClickFix Guard

A Manifest V3 browser extension that detects ClickFix-style social engineering —
fake CAPTCHA or "human verification" pages that silently write a command to the
clipboard and then instruct the visitor to paste it into Win+R or a terminal —
and warns the user before the command is run.

Works on Chromium-based browsers (Chrome, Edge, Brave).

## Why the browser

Nothing is downloaded in a ClickFix attack and no file lands on disk; the user is
the delivery mechanism. The browser is the last point at which the payload is
still observable. Once the command reaches the Run dialog, the page is out of the
picture.

## Architecture

```
manifest.json
_locales/                        → en, tr message catalogues
icons/idle/                      → neutral toolbar icon (16/32/48/128)
icons/alert/                     → red icon, shown only on the tab that triggered
src/
  detection/indicators.js        → keyword/regex lists, weights, clipboard analysis
  detection/default-allowlist.js → built-in defaults for keys the Admin console doesn't set
  shared/policy-core.js          → Admin console policy → effective policy, allowlist rules
  content/injected.js            → MAIN world; hooks the clipboard APIs, ships raw text
                                   to content.js over a private MessagePort
  content/content.js             → isolated world; scores clipboard + DOM text,
                                   renders the banner
  background/service-worker.js   → applies the Admin console policy, logs
                                   detections, owns all storage writes, webhook
  popup/                         → recent detections, trusted sites, policy source
managed_schema.json              → the settings the Admin console can set
tests/e2e.py                     → end-to-end tests against the real extension (not packed)
```

### Why one layer isn't enough

**Late DOM injection.** Many ClickFix kits reveal the instructions only after the
fake verification step. A single `document_idle` scan misses this, so `content.js`
keeps a `MutationObserver` running.

**Unicode and obfuscation evasion.** Full-width characters (`Ｗｉｎ+Ｒ`) or
strings split in JavaScript (`"power"+"shell"`) defeat plain matching. The text
layer applies NFKC normalisation and strips zero-width characters; more
importantly, the real command is caught *at the moment it is written to the
clipboard*, which is independent of how the source was obfuscated.

**The strongest signal is behaviour, not text.** No legitimate site silently
writes a PowerShell or bash command to the clipboard on the user's behalf. The
clipboard hook carries far more weight than any text indicator.

### Scoring

`TEXT_PATTERNS` in `indicators.js` and the clipboard hook in `injected.js`
together produce a score. Once it crosses the threshold (default 5) the banner is
shown and the detection is logged and optionally posted to a webhook.

The clipboard signal is graded, not binary:

| Signal | Weight | Fires when |
|---|---|---|
| `clipboard` | 6 | The copied text matches a LOLBin/command keyword |
| `clipboardOpaqueBlob` | 3 | No keyword, but a single whitespace-free *token* of ≥40 base64-alphabet characters containing a digit or mixed case. Supporting evidence only: a bare blob isn't a runnable command and "copy API key / token" buttons write exactly this, so on its own it stays under the threshold |
| `clipboardAfterVerifyClick` | 4 | No keyword, but written silently within 800 ms of a click (or Enter/Space) on a control that looks like a verification/CAPTCHA widget. Adds to `clipboardOpaqueBlob` (3 + 4 crosses the threshold) |

If none of the three match — a documentation site's "copy the install command"
button, for example — nothing is scored. That is deliberate; scoring it produces
far too many false positives on developer-facing sites.

**A user copying what they selected is not a clipboard write.** Web apps with
their own copy handling (Notion, Jira, GitLab, wikis…) fill
`event.clipboardData` themselves on every Ctrl+C — the same API a pastejacking
page uses — and people copy runbooks with `curl` lines and cells holding tokens
all day. The difference is *what* gets written: the app writes the text the
user selected, a pastejacker writes something else. So a copy is not scored
when the copy event is trusted (a real key press or menu command), it wasn't
fired by the page calling `execCommand("copy")`, and the text written is, in
order, at least 90% made of the words selected on screen at that moment — the
case where a plain browser copy would have produced the same clipboard with no
page code involved. Anything else (a swapped payload, a page-dispatched copy
event, a scripted copy) is scored as before. Canvas-rendered editors such as
Google Docs and Sheets have no DOM selection to compare against; those are
covered by the allowlist instead.

There is no settings UI in the extension. The threshold, the allowlists and the
webhook are set centrally from the Admin console (see
[Central management](#central-management-admin-console)).

To extend detection, add `{ re, label }` entries to `indicators.js`; `content.js`
does not need to change.

> **A false-positive class worth knowing about.** SHA-1/256/512, MD5 and git
> commit hashes are pure hex, which is a subset of the base64 alphabet — a "copy
> checksum" button used to trip `opaqueBlob` on its own and push the score to the
> threshold in a single step. `HEX_ONLY` in `indicators.js` now excludes pure-hex
> strings; real `-EncodedCommand` payloads (UTF-16LE base64, mixed case, `=`
> padding) are still caught. Note that *lowering* the threshold would make this
> worse, not better. When you see a false positive, look at which signal fired
> (the `indicators` list in the popup) and fix the root cause; the threshold is a
> last resort.
>
> **A second one, same signal:** `opaqueBlob` originally stripped *all*
> whitespace from the clipboard text before checking for a ≥40-character
> base64-looking run. That's fine for a single pasted blob, but it also means
> any long plain-English paragraph collapses into one giant letters-only run
> once its spaces are gone — which fits the base64 alphabet just as well as a
> real payload does. Copying a translated sentence on `translate.google.com`
> (or any long-enough prose elsewhere) could trip it with zero relation to an
> encoded command. `looksLikeOpaqueBlob()` in `indicators.js` now judges each
> whitespace-delimited *token* on its own — a real blob is written as one
> unbroken token to begin with, prose never is — and additionally requires a
> digit or mixed case, which every real base64 blob has and a long plain word
> never does. `translate.google.com` / `*.translate.goog` are deliberately
> **not** in the default allowlist despite being a common false-positive
> trigger: Google Translate's proxy domains are a documented ClickFix/phishing
> hosting vector (a lure page rendered through `translate.goog` inherits a
> trusted-looking Google domain), so the fix belongs in the detection logic,
> not in skipping instrumentation on that host.

## Case study: why the behavioural layer exists

A campaign observed in the wild used a compromised WordPress site as the lure and
fetched the payload from a separate host:

```js
function dc(v, i) { v = atob(v); if (i === 4) return v; return dc(v, i + 1); }
// the encoded command is fetched from the C2, never written to the DOM
var cmd = dc(cmcp, 1);              // four nested atob() calls, decoded at runtime
navigator.clipboard.writeText(cmd)  // only once the "human verification" box is clicked
```

Static text scanning cannot catch this — the command never reaches the visible
DOM or the page source, it is decoded in memory and handed straight to
`writeText()`. Hooking at API level makes the obfuscation irrelevant: whatever
the source looked like, the real decoded string is visible at call time.

The remaining gap was that the decoded command need not contain any keyword from
`CLIPBOARD_SUSPICIOUS` — an attacker using a LOLBin outside the list would slip through.
That is what `clipboardAfterVerifyClick` closes: the verification checkbox and
the "verifying" overlay class flow are a recognisable pattern, so `content.js`
watches clicks and Enter/Space on such controls and scores any silent clipboard
write in the following 800 ms even when the content doesn't match.

`test-pages/level5-keywordless-behavioral.html` reproduces exactly this scenario.

**Residual risk:** `CLIPBOARD_SUSPICIOUS` and `VERIFY_ELEMENT_RE` are still fixed regex
lists. An attacker who both avoids known LOLBin names *and* hides the trigger
behind a control that doesn't look like verification (a plain "Continue" button)
leaves all three clipboard signals silent. What remains is the text layer picking
up instructions elsewhere on the page. Keep all the layers; don't rely on one.

## Indicators covered

- **PowerShell:** `iex` / `Invoke-Expression`, `irm` / `iwr` / `Invoke-RestMethod`, `-EncodedCommand` / `-enc`, `-WindowStyle Hidden`, `-NoProfile`
- **Living-off-the-land binaries:** `mshta`, `certutil`, `bitsadmin`, `wscript`/`cscript`, `regsvr32`, `rundll32`, `forfiles`, `schtasks /create`, `msiexec /i http...`
- **macOS:** `osascript -e`, `curl ... | bash`, `sudo bash -c`, `xattr -c`, `chmod +x`
- **Fake verification wording:** "I'm not a robot", "verify you are human", "press and hold" and Turkish equivalents — low weight on their own, since legitimate challenges use similar wording; the value appears in combination with the clipboard signal
- **General:** `base64 -d`/`--decode`, Run dialog wording in English and Turkish

Deliberately out of scope:

- Text hidden in CSS `::before`/`::after` generated content, which is not part of
  `innerText`. Demonstrated in the level 4 test page.
- Instructions delivered as an image rather than text. OCR over a page screenshot
  would be needed, at a significant performance and privacy cost.

## Toolbar icon

An icon that is permanently red gets tuned out, so there are two sets.
`icons/idle/` is the default on every tab. `icons/alert/` is applied by
`chrome.action.setIcon({ tabId, ... })` only on the tab where the threshold was
crossed, along with a `!` badge.

A `chrome.tabs.onUpdated` listener resets the icon and badge as soon as a tab
*starts* navigating, so a past detection doesn't stay flagged forever. Known
limitation: `history.pushState` navigation inside an SPA doesn't fire
`status: loading`, so the icon can stay red until the next full page load.

## When the page knows about the extension

A ClickFix kit that has seen this extension can target it directly, so the
layers are built to survive that, not just to catch the naive case.

**Clipboard hooks (`injected.js`).** Hooks sit on `Clipboard.prototype`,
`Document.prototype.execCommand`, `DataTransfer.prototype.setData` and
`DataTransferItemList.prototype.add` — not on the `navigator.clipboard`
instance, which `Clipboard.prototype.writeText.call(navigator.clipboard, x)`
would simply walk around. Copy-event hijacking ("pastejacking": a `copy`
handler that swaps the data via `event.clipboardData`) is covered. Same-origin
iframes are separate JS realms with their own unhooked prototypes; they are
patched the moment the page reaches into them via `contentWindow` or
`contentDocument`.

`injected.js` shares the page's JS world, so the page can replace any builtin
— `RegExp.prototype.test`, `Array.prototype.push`, `window.postMessage` — to
blind it. Every builtin it needs is therefore captured before any page script
runs, each argument is converted to a string once and that exact string is
what reaches the real API (so a `toString()` that answers differently the
second time can't show us one thing and write another), and **no analysis
happens in the MAIN world**: the raw text goes over a private `MessagePort` to
`content.js`, which matches it in the isolated world where the page can't
touch the regexes. The port is handed over by a handshake that finishes before
any page script can intercept it.

**Banner (`content.js`).** Its contents sit in a closed shadow root — the page
can't query or click its buttons, and "Trust this site" ignores synthetic
clicks regardless (`event.isTrusted`). The host element's inline style is all
`!important`, and a guard puts the banner back if the page removes it, strips
its style/attributes, or stacks an element after it (up to 50 repairs, so two
scripts fighting can't spin forever). The red toolbar badge, set by the
service worker, is outside the page's reach either way.

**Residual risk.** A page that reaches a fresh same-origin iframe via
`window.frames[i]` (rather than `contentWindow`) before Chrome injects the
content scripts into it can still obtain unhooked prototypes; a page that
fights hard enough can cover the banner visually (e.g. with top-layer
elements). A system notification (`chrome.notifications`) would be out of the
page's reach entirely. It needs a permission with an install warning; Chrome
grants that silently to force-installed extensions, but a user-installed copy
is disabled on update until the user re-approves it — worth adding once every
install is policy-managed.

## Central management (Admin console)

What is allowlisted, what can never be allowlisted, the score threshold,
whether users may trust sites themselves and the detection webhook are all set
as **Chrome extension policy** — from the Google Admin console, or equally
from Windows GPO/registry, Intune or a macOS configuration profile. Nothing
about it depends on a particular person's account or key: anyone holding the
right admin role can change it, the Admin console keeps an audit trail, and
users can't override it.

Admin console: *Devices → Chrome → Apps & extensions → Users & browsers →*
select the org unit → *ClickFix Guard* → **Policy for extensions**:

```json
{
  "allowlist":      { "Value": ["intranet.example.com", "qa.example.com"] },
  "threshold":      { "Value": 5 },
  "allowUserTrust": { "Value": true },
  "webhookUrl":     { "Value": "https://soc.example.com/clickfix" }
}
```

| Key | Type | Default | |
|---|---|---|---|
| `allowlist` | hostnames | built-in list | **Added to** the built-in list (AI assistants, translation tools, dev docs…); matches subdomains |
| `neverAllowlist` | hostnames | built-in list | **Added to** the built-in list of multi-tenant hosts; always scanned, wins over every allowlist |
| `removeFromBuiltin` | hostnames | — | Exact hostnames taken out of either built-in list |
| `threshold` | 1–100 | 5 | Score at which the banner shows |
| `allowUserTrust` | bool | `true` | Pilot switch for "Trust this site" |
| `scanPrivateHosts` | bool | `false` | Also scan pages opened by a private IP address or `localhost` |
| `webhookUrl` | HTTPS URL | — | See below |
| `includeUserEmail` | bool | `false` | Adds the Chrome account's email to webhook messages |
| `includeClipboardText` | bool | `false` | Adds the copied text and the page's command lines to webhook messages |

The keys are declared in `managed_schema.json`, and every key is optional. The
lists are **additive**: the Admin console only needs the organization's own
entries (intranet, internal API docs), a short list can't silently drop the
built-in protection, and entries added to the built-in lists in later releases
reach managed browsers without anyone touching the policy. Taking a built-in
entry out is a separate, explicit key. (Up to 0.4.2 a list set in the Admin
console *replaced* the built-in one.)

Hostnames are forgiving about case, whitespace, a leading `*.` or a pasted URL.
`localhost` is accepted as a special case, though since 0.4.6 it is skipped
anyway (see `scanPrivateHosts` below).
An entry that has no effect — not a hostname with at least two labels (`"com"`
would allowlist every `.com` site), an allowlist entry inside `neverAllowlist`,
a `removeFromBuiltin` entry that isn't built in — is listed in the popup, so a
typo is visible instead of silently ignored.

Because policy can differ per org unit, the pilot group can have
`allowUserTrust: true` while everyone else has `false`.

**Webhook.** With `webhookUrl` set, the service worker POSTs every detection
there. A Slack incoming webhook (`https://hooks.slack.com/services/...`) gets a
formatted message; any other URL gets the raw JSON (`url`, `score`,
`indicators`, `tabId`, `time`, `installId`, `platform`, `chromeVersion`,
`extensionVersion`, and `user` / `clipboardText` when enabled) for a SIEM or HTTP collector.
The page URL in the Slack message is defanged (`hxxps://lure[.]example`) and in
code formatting, and link unfurling is off, so nobody in the channel clicks
through to the lure and Slack's servers don't fetch it.

*Who reported it:* an extension can't read the machine's hostname, so each
message carries the OS, Chrome and extension version, and `installId` — a random
ID generated once per install that ties repeat detections from one browser
together without identifying anyone. With `includeUserEmail: true` in the
policy, the email of the account signed in to Chrome is added as `user`. That's
personal data sent next to the URL the person visited, so it's off by default.
It needs the `identity.email` permission, which Chrome grants without a prompt
for force-installed extensions; a user-installed copy would ask on update.
Without it, the SOC can still find the person by matching the message's time and
URL against proxy/DNS logs.

*What was copied:* with `includeClipboardText: true`, the text the page put on
the clipboard (the clipboard write that added to the score) is added as
`clipboardText`, cut to its first 500 characters (`clipboardTextTruncated` then
says so). In Slack it is a code block with its URLs defanged and `<`, `>`, `&`
escaped, so the attacker's text can't ping `@channel` or make a link. On a false
positive this is what the person copied themselves — a query, a token, customer
data — so it's off by default, it is never written to the extension's own log,
and it belongs only in a restricted channel. Detections from page text alone
have no copied text.

*What the page asked for:* the same switch adds `pageText`, up to three lines
of the page that name a command keyword (`irm`, `iex`, `cscript`, `curl … | bash`
and the rest of the command indicators), at most 200 characters each and 500 in
all. Lines naming several keywords come first, since those are usually the
command itself; a long line is cut around its first keyword. This is the only
way to learn the command when the detection came from page text alone, or when
the person selected and copied it by hand (an own-selection copy is not
reported). It is what the page *shows*, which can differ from what it puts on
the clipboard, so it is a field and a Slack block of its own ("Command on the
page"). It carries the same false-positive risk as the copied text and is
handled the same way.

The webhook URL is distributed to every managed browser, so
treat it as semi-public: `managed_schema.json` marks it `sensitiveValue`
(masked on `chrome://policy`), but that only deters casual viewing — use a
dedicated channel and rotate the URL if it's abused.

Chrome delivers policy changes to browsers on its own schedule (typically
within a few hours; *Reload policies* on `chrome://policy` forces it on one
machine). The extension applies a change as soon as Chrome delivers it — no
extension update, no restart. The popup shows whether the organization's
settings or the built-in defaults are in effect.

### Allowlist semantics

- **`neverAllowlist`** is checked first, against the host being visited, and
  wins over both allowlists. It holds free and multi-tenant hosting domains —
  `github.io`, `pages.dev`, `workers.dev`, `netlify.app`, `vercel.app`,
  `sites.google.com`, `translate.goog`, `notion.site`, `web.app`,
  `azurewebsites.net` and similar — plus the user-content domains AI tools
  serve shared artifacts and generated previews from (`claudeusercontent.com`,
  `oaiusercontent.com`, `usercontent.goog`, `hf.space`). These are exactly what
  attackers use to put a ClickFix page behind a trustworthy-looking domain. So
  an admin allowlisting `google.com`, or a user trusting it, still leaves
  `sites.google.com` scanned; an allowlist entry that falls entirely inside it
  is listed in the popup as having no effect. Taking a host off `neverAllowlist`
  (`removeFromBuiltin`) is the only way to allowlist it — a deliberate
  decision, not a side effect.
- **Admin allowlist** (`allowlist`) matches the hostname and its subdomains. On
  an allowlisted host the extension turns itself off — no scanning, no scoring.
  `about:blank` and `srcdoc` frames (rich-text editors live in these) count as
  the host that created them. Otherwise it
  applies per frame: allowlisting `claude.ai` doesn't silence a shared
  artifact embedded from `claudeusercontent.com`, because anyone can publish
  one.
- **Private addresses** are skipped unless `scanPrivateHosts` is `true`: a
  page opened by a loopback, private or link-local IP literal (`127.x`, `10.x`,
  `172.16–31.x`, `192.168.x`, `169.254.x`, `fc00::/7`, `fe80::/10`) or by
  `localhost`. These are dev servers and internal admin UIs, and whoever can
  serve a lure from them is already inside. Internal *hostnames* look like any
  other site from the browser and still need the admin allowlist.
- **Built-in path exemptions** cover two vendor tools that live on a
  `neverAllowlist` host: the Apps Script editor (`script.google.com/home/…`,
  `/u/<n>/home/…`, legacy `/d/<id>/edit`) and Kudu's WebSSH console
  (`<app>.scm.….azurewebsites.net/webssh/…`). Only the vendor's code runs on
  those paths; Apps Script web apps under `/macros/` and everything else on
  those hosts stay scanned. They are not configurable.
- **User trust** (the banner's "Trust this site", see below) is exact-hostname
  only and only counts while `allowUserTrust` is `true`.
- Allowlisting an AI assistant's own host has a known cost: a lure posted as a
  *shared chat* on that host (instructions plus a command in a code block) is
  not scanned. The clipboard still ends up with the command; the EDR rules
  under [Defence in depth](#defence-in-depth) are what catches it after that.

### Trusting a site from the banner (pilot)

While `allowUserTrust` is `true`, the banner shows a **"Trust this site"** button
next to ×. It's a bigger action than closing a banner, so:

- a native `confirm()` names the hostname and the consequence first;
- the service worker — not the page's content script — does the write, after
  re-checking the policy against the sender's real URL, and serialises all
  storage writes so two tabs can't overwrite each other's additions;
- it's logged to `allowlistLog` and shown in the popup under **"Manually trusted
  from the banner"**, so a site silenced by a click never becomes invisible.

User entries live in their own `userAllowlist` key. (Up to 0.3.0 they were
merged into one `allowlist` key together with the built-in defaults, which froze
those defaults for that user; 0.4.0 migrates the user-added part over.) Setting
`allowUserTrust` to `false` hides the button everywhere **and** ignores
everything users trusted earlier — the switch for ending the pilot, or for
reviewing `allowlistLog` entries and promoting the legitimate ones to the admin
allowlist.

## Tests

`python3 tests/e2e.py` loads the unpacked extension into Chrome for Testing
(downloaded once into `~/.cache/clickfix-guard/`; branded Chrome no longer
accepts `--load-extension`) and drives it over the DevTools protocol: every
test-page level, the allowlist rules on real-looking hostnames (all resolved to
a local HTTPS server), own-selection vs pastejacking with a real Cmd+C, the
trust button with a real click, and a check that every copy technique still
reaches the clipboard through the hooks. Standard library only; `-k name` runs
one group. `tests/` is `export-ignore`d, so it isn't in the packed extension.

## Install

### From source

1. Open `chrome://extensions` and enable **Developer mode**.
2. **Load unpacked** and select the `clickfix-guard/` folder.
3. Follow `test-pages/README.md` to walk the six levels and confirm the banner
   fires when expected.

### Managed deployment

Publish to the Chrome Web Store with private or domain visibility, then
force-install by ID from the Admin console under
*Devices → Chrome → Apps and extensions → Users and browsers*, and set its
settings under **Policy for extensions** on the same page (see
[Central management](#central-management-admin-console)).

Alternatively, self-host: serve the `.crx` and an update manifest from your own
HTTPS server, add that manifest URL to `manifest.json` as `update_url`, repack
with your own key, and force-install by ID with the custom URL. Note that after
the first install the browser follows the `update_url` baked into the packed
extension, not the one in the policy — point it at a hostname you will keep
(the `ExtensionSettings` policy's `override_update_url` can redirect it later).

## Defence in depth

A browser extension can delay the user but a determined one can still paste and
run, and an attacker can reword the page to dodge the indicators. Pair it with:

- An EDR/SIEM correlation rule for `explorer.exe → powershell.exe/cmd.exe` with
  `-enc`/`-e`, especially shortly after browser activity.
- PowerShell script block logging, and Constrained Language Mode where feasible.
- The relevant Windows ASR rules, e.g. blocking execution of potentially
  obfuscated scripts.
- A real reporting path behind the banner's advice — a chat button or a ticket —
  rather than advice alone.

Disabling Win+R is generally not worth it; it breaks legitimate workflows, and
visibility is the more sustainable investment.

## Localisation

User-facing strings live in `_locales/`. English is the default; Turkish is
included. To add a language, copy `_locales/en/messages.json` to a new locale
folder and translate the `message` values.

## Licence

MIT. See `LICENSE`.
