# Odoo Upgrade Agent

Two small tools that let the ITILITI upgrade panel work with any Odoo hosting provider, without enabling Odoo's database manager (`list_db`) or sharing the master password.

## `upgrade_panel_agent/`: Odoo module

Lets the panel fetch a backup of the database and, in a staging or test database, put in an upgraded copy. Off by default.

**Install** it like any custom module: CloudPepper (*Details → Addons → add this repository*), Skysize/Odoo.sh (add it to your deploy repository), or your own server (copy it into `addons_path`). It depends only on `base` and works on Odoo 17, 18, 19 and 20. The screens are in English and Norwegian.

**Use** (*Settings → Upgrade panel agent*):

1. **Create new key.** It is shown once and stored only as a hash.
2. Optionally restrict access to the panel's IP address, then **Open access** (default 4 hours, at most 72).
3. Paste the address and key into the panel (*New job → Via agent*).

Replacing a database is off by default, only for staging or test databases, and expires after 24 hours.

## `ssh/odoo-upgrade-receive`: receiver script

Lets the panel restore an upgraded database over SSH with a key that can run nothing else. Setup instructions, with your own address and checksum filled in, are in the panel under *Settings → SSH*.
