# Odoo Upgrade Agent

Two small tools that let the Odoo upgrade panel work with any hosting provider without enabling Odoo's database manager (`list_db`) or sharing the master password.

## `upgrade_panel_agent/` – Odoo module (fetch backups)

Install it like any other custom module (CloudPepper: *Details → Addons → add this repository*; Skysize/Odoo.sh: add to your deploy repository; own server: copy into `addons_path`). Depends only on `base`; tested on Odoo 17, 18, 19 and 20.

In Odoo: *Settings → Upgrade panel agent*

1. **Create new key** – shown once, stored only as a hash.
2. Optionally restrict to the panel's IP, then **Open access** (default 4 hours, max 72).
3. Paste the address and key into the panel ("New job → Via agent").

By default the agent can only read a backup of its own database. Every call is logged; after 10 wrong keys from one IP address within 15 minutes, that address is blocked for a while (access for the panel is not closed). The screens are in English and Norwegian, following the user's language.

### Health check (1.2)

Read only: installed modules without code on the server, modules whose code version differs from the database, modules stuck in an operation, neutralization (active crons and mail servers) and errors in the log file from the last hour.

### Replace a staging database (1.1)

In a **staging/test** database you can let the panel replace the database with an upgraded copy: tick *This database is a staging/test copy* and press **Allow replace** (off by default, per database; the permission expires after 24 hours). The panel then uploads the copy in small chunks (no proxy upload limits), and the agent

1. checks size and SHA-256,
2. restores it as a new database next to the current one, with filestore,
3. neutralizes it (crons, mail servers, payment providers off, new `database.uuid`) and copies the agent settings over,
4. swaps the names: the current database is kept as `<db>_forrige_<timestamp>`, the copy takes its name.

If anything fails before the swap, nothing is replaced. The copy must have `upgrade_panel_agent` installed (the panel does this). Never allow replace in production.

## `ssh/odoo-upgrade-receive` – receiver script (upload results)

Lets the panel restore an upgraded database over SSH with a key that can run nothing else:

```
sudo curl -fsSL -o /usr/local/bin/odoo-upgrade-receive https://raw.githubusercontent.com/itilitias/odoo-upgrade-agent/main/ssh/odoo-upgrade-receive
sudo chmod 755 /usr/local/bin/odoo-upgrade-receive
```

Then add the line shown in the panel (*Settings → SSH*) to `~/.ssh/authorized_keys` of the user Odoo runs as:

```
command="/usr/local/bin/odoo-upgrade-receive",restrict,from="<panel ip>" ssh-ed25519 AAAA… odoo-upgrade-panel
```

Verify the script before using it: the panel shows its SHA-256 checksum under *Settings → SSH* (compare with `sha256sum /usr/local/bin/odoo-upgrade-receive`).
For a key that only works on one server, use *Create separate key* on the same page.

Optional `/etc/odoo-upgrade-receive.conf`:

```
[receive]
odoo_conf = /etc/odoo/odoo.conf
allow_overwrite = false
# Databases the panel may create/replace (wildcards ok). Empty = new databases only, never replace:
allowed_dbs = staging-*
after_restore =
```

Source of truth: `agent/` in the upgrade panel repository.
