# careless-tunnel

Share a website, app, or game server running on your home computer with the
rest of the internet, through a small server you rent. You don't need to touch
your router or set up port forwarding. Once it's running, you manage what you
share from a simple page in your browser at `http://127.0.0.1:24532`.

It works on Windows, Mac, and Linux, and everything between your computer and
your server is encrypted. careless-tunnel is still young, so test it before you
rely on it.

## What you need

- **A small rented Linux server**, for example from Hetzner or DigitalOcean.
  The cheapest plan is fine, and Ubuntu 24.04 is a good pick. You need to be
  able to log in to it and use `sudo`.
- **A domain name you own** (optional, recommended), such as `example.com`. With
  a domain you get secure `https://` links and one-line invites for your
  computers.

## Part 1: Set up your server (once)

Run these commands while logged in to your server.

### Step 1 (optional): Point your domain at your server

On your domain provider's website, open the DNS settings and add two **A
records** that point to your server's IP address (your server provider shows
it; here it's `203.0.113.10`):

| Type | Name | Points to | Covers |
| --- | --- | --- | --- |
| A | `@` | `203.0.113.10` | `example.com` |
| A | `*` | `203.0.113.10` | every name ending in `.example.com`, like `app.example.com` |

It can take from a few minutes to an hour before the new records work.

### Step 2: Install careless-tunnel

**With a domain (recommended).** This sets up `https://app.example.com`,
padlock included, using a free program called Caddy. Install Caddy first (this
works on Ubuntu 24.04+ and Debian 12+; for other systems see
[Caddy's install guide](https://caddyserver.com/docs/install)):

```bash
sudo apt install -y caddy
```

Then install careless-tunnel, putting your own name in place of
`app.example.com`:

```bash
curl -fsSL https://github.com/mrborghini/careless-tunnel/releases/latest/download/install.sh \
  | sudo bash -s -- --role server --https-proxy app.example.com:3000 --ufw
```

`3000` is the port your web app uses on your computer (see
[example 1](#share-a-web-app-on-your-domain)).

**Without a domain:**

```bash
curl -fsSL https://github.com/mrborghini/careless-tunnel/releases/latest/download/install.sh \
  | sudo bash -s -- --role server --ufw
```

Without a domain you can still share games and apps, but the one-line invites
in Step 3 aren't available. Follow the instructions the installer prints at the
end instead, or use an [offline invite](docs/reference.md#offline-invites).

`--ufw` adds the ports careless-tunnel needs to the server's firewall. If your
server provider also has a firewall in its website, allow the same ports there:
**UDP 9000**, plus **TCP 80 and 443** if you have a domain.

Want to check the installer before running it? See the
[verified install](docs/reference.md#verified-pinned-install).

### Step 3: Create an invite for a computer

```bash
sudo careless-tunnel invite --expose "tcp:3000"
```

`--expose` is what that computer shares to start with: here port 3000, matching
Step 2. You can change it later from the dashboard. (The installer from Step 2
prints this command for you at the end, ready to copy.)

This prints a one-time setup command for Linux and Mac, and one for Windows.
Each invite works **once** and **expires after 15 minutes** (add `--ttl 2h` for
longer, up to `24h`). Keep it for your own computer, or send it privately to the
person who sets up theirs.

## Part 2: Connect your computer (Windows, Mac, or Linux)

### Step 1: Paste the invite command

- **Windows:** open **PowerShell** from the Start menu, paste the Windows line,
  and press Enter.
- **Mac or Linux:** open **Terminal**, paste the "Linux / macOS" line, and press
  Enter. It may ask for your computer's password. That's normal.

It downloads careless-tunnel, verifies the download, and starts it in the
background. Nobody needs the server's password, and nobody has to deal
with HTTPS certificates.

### Step 2: Open your dashboard

When it finishes, it shows:

```text
  Open this URL in your browser to view & manage domains/ports:
    http://127.0.0.1:24532
```

Open **<http://127.0.0.1:24532>** in a browser on that same computer. You can see
whether everything is connected, and **add**, **edit**, or **remove** what you
share with a few clicks instead of a terminal. Only that computer can open this
page.

## Examples

### Share a web app on your domain

Your app runs on your computer on port 3000, and you want it at
`https://app.example.com`.

1. Install the server with `--https-proxy app.example.com:3000` (Part 1, Step 2).
2. Share port 3000 from your computer: use an invite with `--expose "tcp:3000"`,
   or in the dashboard click **+ Add service**, choose **Game or app (TCP
   port)**, and enter `3000`. The server takes care of the domain and padlock,
   so your computer only shares the port.
3. Open `https://app.example.com`.

For more sites, run the Step 2 command again with one `--https-proxy` for each
site, for example
`--https-proxy app.example.com:3000 --https-proxy blog.example.com:8080`. List
all of your sites every time. Computers you already connected keep working.

### Share a Minecraft server

Your Minecraft Java server runs on your computer on port 25565.

1. In the dashboard, click **+ Add service** and pick **Minecraft Java**
   (`tcp:25565`).
2. On the server, open that port once:

   ```bash
   sudo ufw allow 25565/tcp
   ```

   If your server provider has its own firewall, allow TCP 25565 there too.
3. Friends connect to `example.com:25565` (or `203.0.113.10:25565`).

### Let a friend share something from their computer

1. On the server, create an invite for what they want to share:

   ```bash
   sudo careless-tunnel invite --expose "tcp:25565"
   ```

   For a game or app port like this one, also allow it in the server's firewall
   (`sudo ufw allow 25565/tcp`), just like in the Minecraft example above.

2. Send your friend the line for their system in a private message. It works
   once and expires after 15 minutes, so an old or used invite is worthless.
3. Your friend follows Part 2 and manages their sharing from their own
   dashboard at `http://127.0.0.1:24532`.

Only invite people you trust: a connected computer can share any port or name
on your server, just like yours. If an invite hasn't been used yet, you can
cancel it with `sudo careless-tunnel invite list` and
`sudo careless-tunnel invite revoke <id>`. To cut off a computer that already
joined, see [removing a device's access](docs/reference.md#removing-a-devices-access).

## Everyday help

- **Open your dashboard:** go to <http://127.0.0.1:24532> on the computer that
  shares.
- **Check the server:** `sudo systemctl status careless-tunnel-server`.
- **Remove careless-tunnel from your computer:** the install ends with an
  `Uninstall:` line. Paste that line into the same kind of window. Lost it?
  [Here are the commands](docs/reference.md#removing-careless-tunnel-from-a-computer).
- **Remove careless-tunnel from the server:**

  ```bash
  curl -fsSL https://github.com/mrborghini/careless-tunnel/releases/latest/download/install.sh \
    | sudo bash -s -- --role server --purge
  ```

  `--purge` also deletes the server's settings and secret key. Use
  `--uninstall` instead to keep them.

## Learn more

- [Full reference](docs/reference.md): every install option and command flag,
  manual setup, systemd services, domain routing, Wake-on-LAN, and idle
  poweroff
- [Security model](docs/security.md) and [how invites work](docs/invites.md)
- [The dashboard in detail](docs/client-ui.md)
- [How the code works](docs/README.md): architecture, protocol, and diagrams
- [Development](docs/development.md): tests, quality checks, and releases

## License

Copyright (C) 2026 careless-tunnel contributors.

careless-tunnel is free software: you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the Free
Software Foundation, either version 3 of the License, or (at your option) any
later version (`GPL-3.0-or-later`).

It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE. See the [GNU General Public License](LICENSE) for more details. Every
release archive ships the `LICENSE` file next to the binary.
