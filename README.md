# **EnvBro: Your New Best Friend for Environment Files**

Tired of juggling multiple environment files? EnvBro is here to help! This CLI (Command-Line Interface) tool helps you manage environments with ease, making it perfect for developers who work on projects with different configuration sets.
**Warning:** It's in beta. Some features are a work in progress yet.

**Features**
------------

* **Find**: Find the right key by what it is for with `envbro find`.
* **Run**: Run a command with a secret in its environment, without printing it, using `envbro run`.
* **Add** and **Describe**: Add single keys and say what they are for, with `envbro add` and `envbro describe`.
* **Unlock**: Type the passphrase once and approve each use with your fingerprint, with `envbro unlock` (Linux).
* **Passphrase** and **Recover**: Change the passphrase, and get back in with a recovery key if you forget it, with `envbro passphrase`, `envbro recovery-key` and `envbro recover`.
* **Help**: Teach your agents all of this with `envbro help`.
* **Register**: Add a new environment to a project from a local file using `envbro register`.
* **Set**: Set the environment for a project by running `envbro set`.
* **Rm**: Remove an environment from a project with `envbro rm`.
* **List**: List all environments available for a project or globally using `envbro list`.
* **Show**: View the contents of a stored environment file.
* **Update**: Move to the latest release with `envbro update`.

**Installation**
---------------

On Linux and macOS (x86_64 and arm64):

```bash
curl -fsSL https://raw.githubusercontent.com/nicolasLuduena/envbro/main/install.sh | sh
```

This downloads the latest [release](https://github.com/nicolasLuduena/envbro/releases), verifies its checksum and installs `envbro` into `~/.local/bin`, without `sudo`. To pick a version or a directory, set these for `sh`:

```bash
curl -fsSL https://raw.githubusercontent.com/nicolasLuduena/envbro/main/install.sh | ENVBRO_VERSION=<version> ENVBRO_INSTALL_DIR=~/bin sh
```

On any other platform, or to build it yourself, use Cargo:

```bash
cargo install envbro
```

**Usage**
---------

A secret is a project's environment, written `<project>/<environment>`. It has one or more keys, which are the variables of an env file. Each key has a description of what it is for.

### Find a Key

```bash
$ envbro find github push envbro
github/envbro-release   GITHUB_TOKEN
  account: nicolasLuduena   access: read/write, envbro repo only
  for: publishing releases   expires: 2027-03-01   tags: push
```

This searches names, descriptions and other metadata, but not values, and never prints a value. You can quote the words together or not. It prints every key that any of the words applies to, starting with the best match. Without words it prints all keys, and with `--json` it prints them as a JSON array.

`find` and `run` warn on stderr about keys that have expired or expire within 14 days.

### Run a Command With a Secret

```bash
envbro run <project_name>/<environment> -- <command>
```

The command gets all keys of the secret as environment variables, but not `ENVBRO_PASSPHRASE`. envbro exits with the command's exit code, or 128 + N if signal N ended it. If the command can't be started, that is 127 if it wasn't found and 126 otherwise.

Values are shown as `***` in the command's output, also with the quotes that `printenv` adds at a terminal. This catches accidents. It doesn't stop a command that wants to give a value away, and it can't recognize:

* a value in another form, such as Base64 or JSON escapes, or with line wrapping or colors inside,
* a part of a value, except whole lines of a value with several lines,
* values of 1 to 3 characters, and lines that short, unless the value stands alone as in `PORT=80`,
* the start of a value at a terminal, if the output pauses in the middle of it. Then up to 3 characters appear, but at most a quarter of the value,
* what the command writes to files or sends over the network.

Other text that is the same as a value is masked too. If a value has quotes or control characters, so is text that is the same as a piece of 8 or more characters between them.

At a terminal, the command gets a terminal of its own, so colors and interactive commands work. If its output or its input is redirected, it gets pipes, and stdout and stderr stay separate. `run` doesn't work on Windows yet.

With pipes, envbro waits until processes that the command left in the background have closed them too, as `| cat` would. A signal such as Ctrl-C ends that. If the signal also ended the command, those processes have 3 seconds to finish. If they take longer, or if nobody reads the last output for another second, the rest is lost and envbro exits with 128 + N. With a terminal of its own, a command can't be suspended with Ctrl-Z. If it stops itself, envbro stops too, and `fg` continues both.

### Add a Key

```bash
envbro add <project_name>/<environment> <KEY> --description "publishing releases" < token.txt
```

The value comes from stdin, without the line break at its end. At a terminal, envbro asks for the value and the description. If you give a description there as well, for example one that an agent suggested, you can still change it.

A key can't be added without a description. These options are optional:

* `--account`: whose key it is.
* `--access`: what it can do.
* `--applies-to`: the environment, repo or host it works for.
* `--expires`: the last day on which it works, as `YYYY-MM-DD`.
* `--tag`: another word to find it by. You can give several. They replace all tags the key had.

If the key is there already, envbro asks before it replaces the value. Without a terminal that needs `--force`. Metadata that you don't give stays as it is.

### Describe a Stored Key

```bash
envbro describe <project_name>/<environment> <KEY> --description "publishing releases"
```

This takes the same options as `add` and only changes what you give. An empty text removes an optional entry, and so does `--expires never`. Use it for keys from older vaults, which have no description yet.

### Teach Your Agents

```bash
envbro help
```

This prints a short guide for agents: how to find a secret, use it in a command and add one, and what to never do with it. It needs neither a vault nor the passphrase. For any agent with a shell, a line such as "Run `envbro help` before you use a secret" in its instructions is enough.

Agents that support skills can also know by themselves when to use envbro. Install the guide as a skill, for example for Claude Code:

```bash
mkdir -p ~/.claude/skills/envbro
envbro help --skill > ~/.claude/skills/envbro/SKILL.md
```

Other agents have another folder for skills. Run this again when you update envbro, so that the skill matches the installed version.

An agent usually has no terminal to type the passphrase at, so it needs `ENVBRO_PASSPHRASE` in its environment, or your fingerprint (see below). `envbro help <command>` and `--help` print the help of single commands.

### Approve With Your Fingerprint

On Linux you can type the passphrase once and then approve what your agents do by touching the fingerprint reader. The agents don't need `ENVBRO_PASSPHRASE` for that.

```bash
envbro setup     # once, needs sudo
envbro unlock    # asks for the passphrase
envbro lock      # when you want the passphrase to be needed again
```

You need a desktop session with polkit and a polkit agent, which is what shows the prompt. How it asks is up to your system: without a reader, or without a fingerprint of yours, that is usually your login password.

**`envbro setup`** installs one file, a polkit policy for your user in `/usr/share/polkit-1/actions`. It shows you the file and the `sudo` command first, and never runs envbro itself as root. You don't have to repeat it when you update envbro. `envbro setup --undo` removes the file again and locks the vault.

**`envbro unlock`** has to run in a terminal that you opened on the desktop, not over SSH or in a `tmux` that was started elsewhere. Otherwise the prompts have nowhere to appear. It starts a background process that keeps the vault's key in its memory. Other envbro commands ask this process, and it asks you. It never gives the key away, only what you have approved:

| Command | How often it asks |
| --- | --- |
| `find`, `list` | once in 10 minutes, for all of them |
| `run` | every time, unless you use `--reuse-approval` |
| `show`, `set`, `add`, `describe`, `register`, `rm` | every time |

With `envbro unlock --reuse-approval 5`, a touch for `run` lets **any** command use the same secret for the next 5 minutes, not only the one that asked. You can choose 1 to 60 minutes. This is only kept until the vault is locked, and only someone with the passphrase can change it.

If you decline, or don't answer for a minute, the command fails and gets nothing. Env files over 32 MB only work with `ENVBRO_PASSPHRASE`. If `ENVBRO_PASSPHRASE` is set, commands use that and never ask, so take it out of your agents' environment.

#### What the prompt can and can't tell you

The prompt names the secret first and then the command that asks, for example `envbro: use github/triage, for: gh issue list`. With `--reuse-approval 5` it says `envbro: let any command use github/triage for 5 min, asked by: gh issue list`.

envbro only does what its prompt says, with the secret that it names. **The command is no proof.** It is what the asking program says its command line is, and any program can make that up. It can also be cut off, and it doesn't show what a script does. If a prompt comes when you don't expect one, decline it.

After each prompt, envbro waits for a second before it shows the next one, so that your finger doesn't approve something you haven't read. After prompts that you didn't approve it waits up to 3 seconds.

#### When the vault gets locked

The key is gone, and the passphrase is needed again:

* when the screen locks, see below,
* before the machine sleeps or hibernates. envbro makes it wait until the key is gone,
* when you log out or restart, or when the compositor or logind ends,
* after `envbro lock`, and when the background process ends for any other reason.

`envbro lock` finds the background process whatever other programs have done to its socket. But run it with the same `XDG_RUNTIME_DIR` as `envbro unlock`, and outside of containers. Otherwise it may say that there is nothing to lock although the vault is unlocked.

If `/proc` is mounted with `hidepid=1`, `2` or `4`, it hides the background process, so that `envbro lock` couldn't find it. `envbro unlock` then fails. Don't turn that on while the vault is unlocked.

envbro notices that the screen locks in one of two ways:

* The compositor says so. Hyprland does, with any lock screen, which includes Omarchy.
* The lock screen tells logind, with its `Lock` signal or `LockedHint`. Not every lock screen does that, and envbro can't tell if yours does. `loginctl lock-session` also counts.

If the compositor doesn't offer it, `envbro unlock` prints a warning. Then let whatever locks your screen run `envbro lock` as well. With `swayidle`, for example: `swayidle timeout 300 'envbro lock; swaylock -f'`.

#### What it doesn't protect against

* Malware that runs as your user. For example, it can:
  * wait until you approve something, and read the secret from the command that gets it,
  * replace envbro, or take the place of its background process, which then gets the value that you type for `envbro add`,
  * register a polkit agent of its own, which shows you another text than envbro's,
  * make so many requests that your own ones have to wait or fail.
* Root, and polkit rules that root has set. envbro refuses if polkit approves something without asking you.

The key itself is locked in memory, so it doesn't get into the swap. The background process writes no core dumps, and your other processes can't read its memory. If the system doesn't allow this, `envbro unlock` fails. Values and the passphrase are only in its memory for a moment and are wiped after that, but that part of its memory isn't kept out of the swap. The same goes for the key while a vault from an older version is upgraded, which happens once. Internal values of the cipher that are derived from the key aren't all wiped before the process ends.

### Register New Environment

Add a new environment to a project from a local file:

```bash
envbro register <project_name> <environment> --path=<file_path> [--describe KEY=TEXT]...
```

Replace `<project_name>`, `<environment>` and `<file_path>` with your actual values. The first environment you register or key you add creates the vault.

envbro asks what each new key in the file is for. Without a terminal, give a `--describe KEY=TEXT` for each of them. Nothing is stored if one is missing. Keys that the environment already has keep their description.

If other content is stored, envbro shows a diff and asks for confirmation (skip with `--force`). Without a terminal, replacing it needs `--force`.

The file has a `KEY=value` on each line, with comments, blank lines, `export` and quotes as usual. envbro refuses a file with other lines. If a line may be the end of a Base64 value without quotes, the error gives its number instead of the key. It doesn't replace `$OTHER` in values.

### Set Environment

Set the environment for a project by running:

```bash
envbro set <project_name> <environment>
```

This decrypts the stored file and writes it into the current directory under the filename it was registered with. If a different file with that name is already there, it shows a diff and asks for confirmation first (skip with `--force`). Without a terminal it needs `--force`, and never prints values.

### Remove Environment

Remove an environment from a project by running:

```bash
envbro rm <project_name> <environment>
```

### List Environments

List all environments available for a project or globally using:

```bash
envbro list [--project=<project_name>]
```

### Show Environment

View the contents of an environment file:

```bash
envbro show <project_name> <environment>
```

This only works at a terminal, so that scripts and agents don't print secrets by accident. They can use `envbro run`.

### Names

Project and environment names have 1 to 64 characters: ASCII letters, digits, `.`, `_` and `-`. They can't start with `.` or `-`. envbro rejects any other name. Keys have ASCII letters, digits, `_`, `.` and `-`, and start with a letter or `_`.

### Update

Install the latest release over the `envbro` you are running:

```bash
envbro update
```

It verifies the checksum before replacing anything, so a failed update leaves the current version in place. envbro never looks for updates on its own. Downloads use `curl` with your usual proxy and certificate settings, including those in `~/.curlrc`.

If the vault is unlocked, the background process stays the old version until you run `envbro lock` or `envbro unlock`.

If you installed envbro with Cargo, this only prints the command to use instead: `cargo install envbro --root <directory>`, with the directory it was installed into. That command installs the version on crates.io, even if you had built envbro from a Git repository or a local copy.

### Passphrase

One passphrase opens the whole vault: the one you give when you register the first environment or add the first key. envbro rejects any other, so a typo can't add an environment that your usual passphrase won't open.

The vault has a random key that encrypts every environment, and the passphrase protects that key. If you forget the passphrase, only a [recovery key](#recovery-key) opens the vault.

```bash
envbro passphrase              # change it
envbro passphrase --new-key    # if the passphrase or the recovery key has leaked
```

**`envbro passphrase`** asks for the current passphrase and then for the new one twice. After that the old one doesn't open the vault any more. The recovery key stays the same.

That is not enough if somebody else may know the old passphrase. The vault's key is still the same, so whoever has opened the vault or a copy of it before could go on reading it.

**`envbro passphrase --new-key`** also replaces the vault's key and encrypts everything again with the new one. The old recovery key stops working, and you get a new one. If only the recovery key has leaked, you can type the same passphrase again. Commands that had the vault open fail and have to be started again. While it runs, the vault needs twice its space on the disk. If an environment can't be read, nothing is changed and the error names it.

It can't do anything about what is already out there:

* Copies of the vault from before, such as backups, still open with the old passphrase and the old recovery key.
* If somebody may have opened the vault or a copy, the secrets in it have leaked. Replace them where they were issued.

If one of these commands is interrupted, the vault opens either as before or completely as after the change. If you can't tell which, try the new passphrase first and then the old one. A copy of all environments that an interrupted `--new-key` leaves behind is removed by the next change of the vault.

This needs a file system that can sync folders, as nearly all local ones can. On any other, copy the vault before `--new-key`: a power loss right after it could lose the environments.

If the vault was unlocked with `envbro unlock`, a new passphrase locks it.

### Recovery Key

The recovery key is a second way to open the vault, for when you forget the passphrase:

```bash
envbro recovery-key    # create one, or replace it
envbro recover         # set a new passphrase with it
```

It is a code such as `23456-789CD-FHJKM-NPRTV-WXY23-45678-9YH3N`. envbro offers to create one when you create a vault at a terminal, and `envbro recovery-key` does it later. With `ENVBRO_PASSPHRASE` set, envbro doesn't offer it. It is shown only once. Write it down or put it into a password manager, and not only on this machine. envbro saves it after you have typed its last group. Until then an old one goes on working. Clear the terminal afterwards if others can look at what it has printed.

You can type it in lower case, and with any dashes and spaces or without them. Four of its characters are a checksum, so envbro can tell you if you have mistyped it. It isn't a passphrase: only `envbro recover` takes it.

Whoever has the recovery key and the vault can read all secrets, as with the passphrase. If it has leaked, use `envbro passphrase --new-key`. Replacing it with `envbro recovery-key` is for when you have lost it. It isn't enough after a leak, for the same reason as above.

These commands are for you and not for your agents. They only work at a terminal, where you type the passphrase or the recovery key. They don't use `ENVBRO_PASSPHRASE`, and your fingerprint isn't enough either. **An agent that knows the passphrase can still get around that** by starting them in a terminal of its own, so this doesn't stop one that means harm. An agent that only uses your [approval](#approve-with-your-fingerprint) knows neither.

### The Vault

The vault is a folder of encrypted files, `~/.envbro` by default, and envbro never sends it anywhere. Several `envbro` processes can use it at once.

Everything about your env files is encrypted: contents, names, filenames and what each key is for. So every command, `list` included, needs the passphrase or [your approval](#approve-with-your-fingerprint). Without it, the folder only shows how many environments there are and how big their files are. envbro refuses contents that were changed or swapped, but it can't tell if someone who can write to the folder puts back an older version of it, which also opens with the passphrase and the recovery key from then.

To move a vault to another machine, copy the whole folder.

### Vaults From Older Versions

Vaults whose names weren't encrypted yet are upgraded the first time you unlock them. Older versions of envbro can't open them after that. If a file in the vault can't be read at that moment, envbro leaves the vault as it is, and only commands that read it work until the file can be read again. The error names the files. Delete those that you give up.

A project or environment whose name isn't valid any more also keeps the vault as it is. Use the older version of envbro to register it under another name and to remove it under the old one.

In those vaults an environment could be any text. `find` and `describe` tell you if they can't read the keys of one because it has a line that isn't `KEY=value`. To fix it, write the file with `envbro set`, correct it and register it again.

Older versions of envbro kept the vault in an [Iroh](https://iroh.computer) database (`iroh-data`), which this version can't open. envbro tells you when it finds one. Register your env files again to start a new vault in the same folder. envbro leaves the old files (`iroh-data` and `manifest.json`) as they are, so you can delete them once you don't need them.

### Environment Variables

* `ENVBRO_PASSPHRASE`: use this passphrase instead of prompting for one, and instead of asking for your approval. The commands that change the passphrase or the recovery key don't use it. After you change the passphrase, it needs the new one.
* `ENVBRO_ROOT`: keep the vault in this directory instead of `~/.envbro`.

**Troubleshooting**
-----------------

If you encounter any issues, please refer to the [Issues](https://github.com/nicolasLuduena/envbro/issues) page on GitHub.

That's it! With EnvBro, managing your environment files has never been easier. Give it a try and see how much time you can save!
