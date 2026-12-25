# Claude Code privacy proxy

Keeps sensitive data out of what Claude Code sends to the AI, in a setup that also saves tokens.

| Layer | What it does | By |
|---|---|---|
| [RTK](https://github.com/rtk-ai/rtk) | Shortens terminal output before the AI reads it | rtk-ai |
| [Ponytail](https://github.com/DietrichGebert/ponytail) | Makes the AI write as little code as possible | DietrichGebert |
| **Privacy proxy** (`privacy_proxy.py`) | Replaces sensitive data with placeholders before it is sent, and puts the real values back in the reply | this repo |

```mermaid
flowchart LR
    C["Claude Code<br/>+ Ponytail"] --> R["rtk-proxy<br/>:18080"] --> P["privacy proxy<br/>:18081"] --> A["api.anthropic.com"]
    C -. "direct route<br/>closed in /etc/hosts" .-x A
```

## Example

What you type, or what Claude reads from a file or the terminal:

```
Please check the account of Budi Santoso (budi@office.example, 081234567890).
Log in to https://portal.office.example/admin?id=7 from 10.20.30.41
password: Sample123!, Cookie: PHPSESSID=abc123def456ghi789; role=admin
```

What the AI receives:

```
Please check the account of PERSON-1 (EMAIL-1, PHONE-1).
Log in to https://DOMAIN-1/admin?id=7 from IP-1
password: PASSWORD-1, Cookie: PHPSESSID=COOKIE-1; role=admin
```

If the AI answers "PERSON-1 can be opened from IP-1", your screen shows the real name and IP. Commands that Claude runs and files that it writes also contain the real values.

> [!NOTE]
> The rules for names, addresses and ID numbers are written for **Indonesian** data. Rules for IPs, domains, emails, cookies, tokens, keys and passwords work in any language.

## Why this setup

**RTK and Ponytail save tokens from two sides.**

- **RTK cuts what goes in.** Output from `git`, tests or logs is often long, while only a few lines matter. On the machine this was built on, it saved 9.5% over about 2,000 commands. The "up to 90%" in RTK's README is about the output of certain commands, not the total bill.
- **Ponytail cuts what comes out.** The AI reuses what already exists and writes the smallest complete change. [Its author's benchmark](https://github.com/DietrichGebert/ponytail#numbers) reports 53% less code, 41% less time and 26% less cost. Those numbers were not measured again here.

**The privacy proxy is there because Claude Code sends more than what you type.** File contents, command output and logs go along too, with any cookies, tokens, passwords, internal IPs and personal data in them. Settings alone are not enough either. Two routes still leaked while `ANTHROPIC_BASE_URL` already pointed at a proxy:

- `WebFetch` sent domain names straight to Anthropic for a check.
- An rtk-proxy that was already running went back to `api.anthropic.com` after its target had been changed.

So `/etc/hosts` closes the direct route. If the proxy is down or a setting is wrong, requests **fail** instead of going out unmasked.

**The privacy proxy comes last** so that it checks everything that leaves, including what RTK has processed.

## What is hidden automatically

- **Network:** IPs, MAC addresses, domains and hosts in URLs. URL paths stay readable so the AI can still analyse them.
- **Secrets:** cookies, tokens, JWTs, API keys, private keys, and passwords with a label (`DB_PASS=...`, `password: ...`, table columns, `curl -u` and similar).
- **Personal data:** common names, emails, phone numbers, Indonesian ID and tax numbers (NIK, NPWP), payment cards, bank accounts, birth dates, addresses and company names (PT/CV).

Well-known public domains such as `github.com` and `example.com` are not hidden.

For anything without a pattern, add one term per line to `~/.privacy-proxy/terms.txt`. It applies at once, without a restart:

```
Project Garuda
COMPANY=Acme Bank
DOMAIN=financesrv
```

Use it for project names, client names, uncommon personal names and short server names. The part before `=` is optional and must be one of the kinds in `KINDS` in `privacy_proxy.py`.

## Setup

Tested on Kali Linux ARM64 with Claude Code 2.1.358, RTK 1.4.0 and Ponytail 5.4.0. You need Linux with systemd, Python 3.11 or later, `jq`, `curl` and `sudo`. The proxy uses only the Python standard library.

### 1. RTK

```bash
curl -fsSL https://raw.githubusercontent.com/rtk-ai/rtk/refs/heads/master/install.sh | sh
rtk init -g
```

In the menu, choose Claude Code and answer **Yes** when it offers the `rtk-proxy` daemon. Run this in a normal terminal, because the daemon is not installed without the menu. Check the result:

```bash
ls ~/.local/share/rtk/bin/rtk-proxy
jq '.hooks.SessionStart' ~/.claude/settings.json      # must contain "rtk hook claude"
```

### 2. Ponytail

Inside Claude Code:

```
/plugin marketplace add DietrichGebert/ponytail
/plugin install ponytail@ponytail
```

### 3. Privacy proxy

```bash
git clone https://github.com/syaifulandy/Claude-Code-Efficient-Privacy.git ~/claude-privacy-proxy
cd ~/claude-privacy-proxy
python3 test_privacy_proxy.py          # every test must say "ok"

mkdir -p ~/.config/systemd/user
cat > ~/.config/systemd/user/privacy-proxy.service <<E
[Unit]
Description=Privacy proxy for Claude Code

[Service]
ExecStart=/usr/bin/python3 -I $PWD/privacy_proxy.py
Restart=always
RestartSec=1

[Install]
WantedBy=default.target
E
systemctl --user daemon-reload
systemctl --user enable --now privacy-proxy      # start now, and after every reboot
```

### 4. Claude Code settings

```bash
cp ~/.claude/settings.json ~/.claude/settings.json.before-proxy
jq '. * {
  env: {
    ANTHROPIC_BASE_URL: "http://127.0.0.1:18080",
    RTK_PROXY_ANTHROPIC_UPSTREAM: "http://127.0.0.1:18081",
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1"
  },
  skipWebFetchPreflight: true,
  disableClaudeAiConnectors: true
}' ~/.claude/settings.json.before-proxy > ~/.claude/settings.json
```

| Setting | Purpose |
|---|---|
| `ANTHROPIC_BASE_URL` | Claude Code sends to rtk-proxy. The RTK hook starts rtk-proxy on this port when a session opens |
| `RTK_PROXY_ANTHROPIC_UPSTREAM` | rtk-proxy forwards to the privacy proxy |
| `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` | Turns off telemetry and other side traffic |
| `skipWebFetchPreflight` | `WebFetch` no longer sends domain names to Anthropic |
| `disableClaudeAiConnectors` | Turns off claude.ai connectors (Gmail, Drive and so on), because they bypass the proxy |

Port 18080 is used instead of RTK's default 8080, so an older rtk-proxy that still points at Anthropic cannot get in the way.

### 5. Close the direct route

```bash
sudo tee -a /etc/hosts <<'E'

# privacy-proxy: only the proxy may reach Anthropic. Delete this block to undo.
0.0.0.0 api.anthropic.com mcp-proxy.anthropic.com http-intake.logs.us5.datadoghq.com browser-intake-us5-datadoghq.com bridge.claudeusercontent.com
:: api.anthropic.com mcp-proxy.anthropic.com http-intake.logs.us5.datadoghq.com browser-intake-us5-datadoghq.com bridge.claudeusercontent.com
E
```

The privacy proxy can still connect, because it asks DNS for the real address. The login server (`platform.claude.com`) and `claude.ai` in your browser stay open.

Close every Claude Code session and open it again. `claude --continue` resumes the last one.

### 6. Check

```bash
./check.sh
```

Every line must say `OK`. A `FAIL` line tells you how to fix it. The check uses no tokens.

## After a reboot

Nothing to do. All parts come back by themselves:

| Part | Started by |
|---|---|
| Privacy proxy | systemd, when you log in to the computer (`systemctl --user enable` in step 3). It also restarts after a crash |
| rtk-proxy | The RTK hook, when you open Claude Code |
| Closed direct route | `/etc/hosts` is permanent |

To be sure, open Claude Code once and run `./check.sh`.

On a server where nobody logs in, run `sudo loginctl enable-linger $USER` once, so the privacy proxy starts at boot.

## See what the AI receives

The last request is stored exactly as it was sent, and each new request overwrites it:

```bash
jq . ~/.privacy-proxy/last_request.json | less
grep -c 'client-name' ~/.privacy-proxy/last_request.json      # 0 = not found
```

Watch live. Every request with sensitive data shows up as `masked: {...}`:

```bash
journalctl --user -u privacy-proxy -f
```

Prove that nothing is sent without the proxy. Claude stays silent until the 20-second limit:

```bash
systemctl --user stop privacy-proxy
timeout 20 claude -p hi
systemctl --user start privacy-proxy
```

## Limitations

**Detection is not 100%.** Of 1,314 samples written to break it, 299 still let something through. The most common misses:

- uncommon or all-lowercase names without a label
- letters-only passwords mentioned without a label
- short server names without a dot

Put the important ones in `terms.txt`. This proxy does not replace a client's permission or your confidentiality rules.

**The AI does not know the real values.** It cannot answer "which IP ends in 41?" or judge how strong a password is. Ordinary text is sometimes hidden too.

**Some features are reduced:**

- Attached images and PDFs are not sent, because their content cannot be checked.
- `WebSearch` for a hidden value searches for its placeholder, so the results are useless.
- claude.ai connectors are off.

**Not protected:**

- Other AI apps, such as claude.ai in the browser, Codex or Gemini.
- Destinations other than Anthropic. `curl`, `git push` and MCP servers that Claude calls get the real values.
- RTK pipelines that hand reading to another model. Check where they send data before you turn one on.
- Data that was sent before this setup was installed.

**Closing the route in `/etc/hosts` stops accidental leaks, not a program that wants to get around it.** A program that uses the IP address directly, does its own DNS lookup or has root access can still connect. Stopping that needs network isolation, such as a namespace or a container.

**The real values stay on your computer in plain text:**

| Location | Content |
|---|---|
| `~/.privacy-proxy/map.jsonl` | Every placeholder with its real value |
| `~/.claude/projects/` | Claude Code chat history |
| `~/.local/share/rtk/` | RTK's command history and part of the output |

Keep these folders out of repositories, shared backups and cloud storage.

**Speed.** New text is checked at about 0.4 MB per second on a 4-core ARM machine. Text that was already checked is remembered, so later turns are fast.

**Not tested:** a fresh `/login` while the direct route is closed. Automatic login renewal does work. If `/login` fails, remove the block from `/etc/hosts`, log in, and add it again.

## Troubleshooting

Start with `./check.sh`. If that is not enough:

| Symptom | What to check |
|---|---|
| Claude cannot connect | `systemctl --user status privacy-proxy` |
| Error `privacy-proxy: upstream ... cannot be reached` | Internet or DNS: `getent -s dns ahosts api.anthropic.com` |
| The proxy runs but its log stays empty | rtk-proxy must forward to `http://127.0.0.1:18081`: `~/.local/share/rtk/bin/rtk-proxy config get --bind 127.0.0.1:18080 anthropic_upstream` |
| rtk-proxy forwards to the wrong address | Stop it with `~/.local/share/rtk/bin/rtk-proxy stop --bind 127.0.0.1:18080`, then open a new Claude session. `config set` does not last |
| An ordinary word keeps being hidden | Delete its line in `~/.privacy-proxy/map.jsonl`, then run `systemctl --user restart privacy-proxy` |

## Undo

```bash
sudo sed -i '/# privacy-proxy:/,/^:: api.anthropic.com/d' /etc/hosts
cp ~/.claude/settings.json.before-proxy ~/.claude/settings.json
systemctl --user disable --now privacy-proxy
```

Then reopen Claude Code. RTK and Ponytail stay installed.

## Third-party licences

RTK is Apache-2.0 with BUSL-1.1 components, including `rtk-proxy`. Ponytail is MIT. This repo contains no code from either.
