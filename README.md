# Guided rsync for Home Assistant

An ingress app for guided rsync transfers between Home Assistant, SSH remotes, and mounted local storage. It includes per-remote SSH keys, host-key pinning, hybrid post-quantum SSH key exchange by default, local path browsing, transfer previews, and cron scheduling.

Install the app from this repository, open its web interface, and follow the remote setup wizard. See [`rsync/DOCS.md`](rsync/DOCS.md) for path access, security, scheduling, and migration details.

This project is based on the [Poeschl Home Assistant rsync app](https://github.com/Poeschl-HomeAssistant-Addons/rsync), licensed under Apache-2.0. See [`LICENCE`](LICENCE).
