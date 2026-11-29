# Computer: each Bot's screen

Each Bot gets its own screen on the server, with a real browser. You can watch it live in the web app and take over.

## How it works

- **Screen:** a virtual display (Xvfb) with a window manager (Openbox) and its own D-Bus session. `botd` starts it on a Bot's first task and stops it after `SCREEN_IDLE_MINUTES` without use. Code: `server/src/screen.rs`.
- **Browser:** [agent-browser](https://github.com/vercel-labs/agent-browser). Each Bot has its own session and Chrome profile in `DATA_DIR/bots/<id>/browser`, so sign-ins persist. Chrome runs headed on the Bot's screen.
- **Desktop apps:** [agent-desktop](https://github.com/vercel-labs/agent-desktop) reads apps through the screen's accessibility bus.
- **Live view:** [voxl](https://github.com/tembo/voxl) streams each screen. `GET /api/bots/<id>/screen` returns `https://<host>:<SCREEN_PUBLIC_PORT>/screen/<port>/?token=...`: the screens have their own origin, apart from the app's ([below](#proxy)). The page is view-only until you click **Take over**. The web app and the Expo client (iframe, or a WebView on phones) both show it; see [ADR 0008](adr/0008-client-screen-auth.md) for how the client keeps the password out of the link.
- **Handoff:** for logins, 2FA, or CAPTCHAs, a Bot runs `botctl handoff "<what it needs>"`. You get a card with **Open screen** and **Done**. The Bot's command waits for your answer. The client also flags the Bot in the sidebar ("Needs you"), pins a banner over its chat, and puts **Done** in the screen panel.

All tools are plain CLIs, so this works the same on every harness. The Bot's system prompt explains them.

At most `MAX_SCREENS` run at once. When all are in use, the least recently used screen of an idle Bot is stopped.

With `ISOLATION=off`, all Bots run as one Linux user, so screens are work surfaces, not security boundaries.

## With per-user accounts

With `ISOLATION=users` ([ADR 0037](adr/0037-per-user-unix-accounts.md)) each screen runs as the account its Bot's runs use: the owner's, or with `ISOLATION_TEAMMATES` a teammate's own for an owner's shared Bot, so each teammate gets a screen of their own ([ADR 0064](adr/0064-teammate-accounts-on-one-server.md)). An admin opens a teammate's with `?for=<user id>`. Design: [ADR 0342](adr/0342-per-user-screens-on-one-server.md).

- **Display:** Xvfb, Openbox, D-Bus and voxl run as the account, through `superbot-run`. The X server lets in only the cookie botd writes to `ISOLATION_DIR/<space>/settings/<bot>/screen.xauth`, which that account reads and nothing else can (the run gets `XAUTHORITY`). botd checks the display's sockets are the account's and that it refuses a client with no cookie, or stops it. Its D-Bus socket is in the account's HOME; its browser profile is in the account's `bots/<bot>/browser`.
- **Live view:** botd listens on the screen's `/screen/<port>/` port itself and pipes each viewer to voxl, which listens on a loopback port as the account. botd checks each connection reaches that account's socket, so a port another account listens on never passes for it.
- **Leftovers:** `/tmp/.X11-unix` must be a sticky folder of root's or botd's (botd makes it if it's missing, else screens stay off and the log says why). A display another account holds, or left files on, is skipped.

## On the owner's machine

With per-user machines ([ADR 0036](adr/0036-bots-on-the-users-machine.md)), a Bot whose owner is routed to a machine runs there, so its screen is there too. Turn it on with `MACHINE_SCREENS=on` (it needs the Bots' own user, on unless `MACHINE_BOT_USER=off`). The machine's agent runs Xvfb, Openbox, D-Bus and voxl as the Bots' user, `superbot-bots`, and botd shows it at the usual `/screen/<port>/` link by piping the viewer through the agent's mutual-TLS port. No port opens on the machine; its firewall is unchanged. botd's ports for these are `MACHINE_SCREEN_PORTS` (default 6960-6999), inside the proxy route below.

Such a Bot is shown from its machine or not at all, never from this server. When the machine is down, outdated, still setting up its Bots' user, or missing a program, the screen request says why. New machines install the programs at first boot; others need `xvfb openbox dbus-daemon` and `voxl` (from [`install-computer.sh`](../deploy/install-computer.sh), or the `voxl` binary placed next to botd, which new machines download). Design: [ADR 0045](adr/0045-screens-on-machines.md).

## Install

`deploy/install.sh` does this for you: it installs the computer when Xvfb, Openbox, voxl, agent-browser or agent-desktop is missing (`--no-computer` skips it), sets `AGENT_BROWSER_SKILLS_DIR`, writes the screens' Caddy site below on port 7443 (`--screen-port`) with `SCREEN_PUBLIC_PORT`, and restarts botd. When UFW is active, the installer allows that port on every run, `--upgrade` included, and removes a screen port it allowed before if `--screen-port` changes. Open it in any cloud firewall or security group too, as for 443 ([firewall notes](../deploy/README.md#computer--screens)). Without Xvfb, Openbox or voxl the app says "Screens are off on this server. Install Xvfb, openbox, and voxl." (`SCREENS=off` does too).

To install it by hand, on Ubuntu 24.04 or later, as root:

```sh
deploy/install-computer.sh <user that runs botd>
```

Then add `AGENT_BROWSER_SKILLS_DIR=/opt/computer/share/agent-browser-skills` to botd's environment and restart it. It prints `Screens: on.`

With Docker Compose there's nothing to install: the published image has all of it, with Debian's Chromium (it has arm64 builds, unlike Chrome for Testing), and Compose's Caddy serves the screens' site below from the `botd` container (`SCREEN_ADDR=0.0.0.0`) on port 7443 (`SUPERBOT_SCREEN_PORT`). Chromium keeps its sandbox there too, through a seccomp profile Compose gives `botd` ([ADR 0107](adr/0107-chromium-sandbox-in-the-container.md)). See [Screens and computer use in Docker](../deploy/README.md#screens-and-computer-use-in-docker) and [ADR 0084](adr/0084-published-image-with-computer-use.md).

Screens work the same with per-user accounts (`ISOLATION=users`, Compose's default), each as its run's account ([above](#with-per-user-accounts)).

The script also adds 4 GB of swap and earlyoom, which kills the biggest Chrome before the server runs out of memory.

## Proxy

The live view needs `/screen/<port>/` routed to that local voxl port, on an origin of its own: the app's host on another port, set as `SCREEN_PUBLIC_PORT` in botd's environment so its links go there. Never route `/screen/` on the app's own origin. The installer's Caddyfile does this; with your own Caddy, next to the app's site:

```
bots.example.com:7443 {
	@screen path_regexp screen ^/screen/(69[0-9][0-9])/
	handle @screen {
		uri strip_prefix /screen/{re.screen.1}
		reverse_proxy 127.0.0.1:{re.screen.1} {
			header_up -Cookie
			header_down -Set-Cookie
			header_down -Clear-Site-Data
			header_down Referrer-Policy no-referrer
			header_down Cross-Origin-Opener-Policy same-origin
			header_down X-Content-Type-Options nosniff
		}
	}
	handle {
		respond 404
	}
}
```

Ports are `6800 + SCREEN_BASE + slot`: 6901, 6902, ... by default. botd refuses to start if `SCREEN_BASE` and `MAX_SCREENS` put them outside this route's 6900-6999. voxl checks its own token, so the route needs no extra login.

Why its own origin ([ADR 0351](adr/0351-screens-on-their-own-origin.md)): with per-user accounts any account may listen on a port in this range that no screen holds, and an account's own screen runs its own voxl. A page served there is the account's, not botd's. On the app's origin its scripts would act as whoever opened it; on its own they can't read the app or send it writes. The route also passes and sets no cookies, since browsers share cookies across a host's ports ([ADR 0342](adr/0342-per-user-screens-on-one-server.md)). Without `SCREEN_PUBLIC_PORT`, botd links screens on the app's origin as before, and warns at startup when per-user accounts are on.

## Troubleshooting

If the app works but a Bot's screen won't load, the screens' port (7443) is probably blocked between the viewer and the server: a cloud firewall that doesn't allow it, or UFW on a server installed by hand. From the viewer's machine, `curl -sI https://<domain>:7443/screen/` should get a 404 from Caddy. Some client networks, corporate proxies and captive portals pass only ports 80 and 443; from there the screens' origin is unreachable even when the server is fine. Use another network or a VPN, or ask for the port to be allowed.

## Sizing

One Bot with Chrome open uses about 0.5 to 1 GB of RAM. Streaming a busy screen uses about one CPU core. A 2 CPU, 8 GB server handles about 3 screens at once.
