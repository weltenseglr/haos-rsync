# Guided rsync

Guided rsync provides a Home Assistant ingress interface for managing SSH remotes and file transfers. The remote must have `rsync` and an SSH server installed.

## Add a remote

Open the app and choose **Add remote**. Enter a name, host, port, and account name. The app creates a separate Ed25519 SSH authentication key for the remote and shows its public key. Copy that public key into the remote account's `~/.ssh/authorized_keys` or the equivalent SSH management screen.

The wizard then shows the remote host-key fingerprint. Compare it with a fingerprint obtained through a trusted channel, such as the remote's local console or its administrator. Confirm it only after it matches. The app pins that host key and refuses changed keys until you review the new fingerprint.

Generated keys are recommended. The advanced import accepts an unencrypted OpenSSH-compatible private key. A private key is a credential: someone who obtains it may be able to access the remote. Do not paste a key unless you understand its source and have permission to use it. See [GitLab's SSH key guidance](https://docs.gitlab.com/user/ssh/).

SSH authentication keys are classical Ed25519 keys for compatibility. The app requires hybrid post-quantum SSH key exchange by default and checks the negotiated algorithm during connection testing. The remote SSH server must support a hybrid algorithm. You can explicitly allow classical key exchange for an individual remote if you accept the weaker transport protection.

## Transfers

Create a transfer by choosing a source and destination. The app supports remote-to-local, local-to-remote, local-to-local, and remote-to-remote transfers. Remote paths are entered as text. Local paths may be typed relative to an allowed root or selected in the folder browser.

Local folders are limited to the configured roots: `/config`, `/share`, `/backup`, and `/media`. USB storage must already be mounted by Home Assistant and visible under one of those roots. The app does not mount arbitrary block devices.

Remote-to-remote transfers relay through temporary storage in the app's `/data` directory. They use both remotes' separate SSH identities and clean up temporary files after completion or a detected transfer failure. Set a per-transfer staging limit from 64 MB to 65,536 MB (4,096 MB by default). Before staging, the app estimates bytes and file count and checks available space and inodes. During staging it monitors the temporary tree and stops rsync if its configured byte or inode ceiling is exceeded, with a 512 MB free-space reserve. This software quota is polled every 50 ms while rsync is writing and can briefly overshoot due to in-flight writes; it is not a kernel-enforced filesystem quota. Data passes through the Home Assistant host.

Transfers do not delete destination files by default. Review the dry-run preview before running a transfer. Destination mirroring must be explicitly enabled and confirmed when editing the transfer.

## Scheduling

Transfers can run manually or on a schedule. Choose a preset or enter a five-field cron expression (`minute hour day month weekday`), for example `0 2 * * *` for 02:00 every day. The schedule defaults to the Home Assistant system timezone (`TZ`) and can be changed per transfer; the UI previews upcoming run times. A transfer does not start again while an earlier run of the same transfer is active. Recent activity shows transfer phase and percentage progress, then the final result.

## Credentials and backups

Private keys are stored in the app's private `/data` directory with restrictive file permissions. The app has no separate vault in this version. App backups may include the private keys; protect exported backups accordingly. Each remote can use a separate key, and rotation keeps the old key active until you confirm the replacement public key is installed. **Export private key** downloads a credential file after a confirmation prompt. Treat it like a password and keep it in an encrypted password manager or backup.

The app ships with a custom AppArmor profile. It allows the app to run its Python, SSH, and rsync processes, access its own data, and read and write the explicitly mapped Home Assistant roots. The app needs write access to these roots because a transfer can target any configured root.

## Updating from the original app

The first start imports the original app's single remote and folder jobs when its previous options are still available. You must verify and pin the remote host fingerprint before the imported jobs can run. Legacy delete behavior is disabled during import. Review the imported transfers, set schedules if needed, and explicitly enable destination mirroring only after checking the preview.
