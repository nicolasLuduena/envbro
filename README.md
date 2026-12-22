# **EnvBro: Your New Best Friend for Environment Files**

Tired of juggling multiple environment files? EnvBro is here to help! This CLI (Command-Line Interface) tool helps you manage environments with ease, making it perfect for developers who work on projects with different configuration sets.
**Warning:** It's in beta. Some features are a work in progress yet.

**Features**
------------

* **Register**: Add a new environment to a project from a local file using `envbro register`.
* **Set**: Set the environment for a project by running `envbro set`.
* **Rm**: Remove an environment from a project with `envbro rm`.
* **List**: List all environments available for a project or globally using `envbro list`.
* **Show**: View the contents of a stored environment file.

**Installation**
---------------

To get started, you can install `envbro` using Cargo:

```bash
cargo install envbro
```

**Usage**
---------

### Register New Environment

Add a new environment to a project from a local file:

```bash
envbro register <project_name> <environment> --path=<file_path>
```

Replace `<project_name>`, `<environment>` and `<file_path>` with your actual values. The first environment you register creates the vault.

### Set Environment

Set the environment for a project by running:

```bash
envbro set <project_name> <environment>
```

This decrypts the stored file and writes it into the current directory under the filename it was registered with. If a different file with that name is already there, it shows a diff and asks for confirmation first (skip with `--force`).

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

### Names

Project and environment names have 1 to 64 characters: ASCII letters, digits, `.`, `_` and `-`. They can't start with `.` or `-`. envbro rejects any other name.

### Passphrase

One passphrase opens the whole vault: the one you give when you register the first environment. envbro rejects any other, so a typo can't add an environment that your usual passphrase won't open.

The vault has a random key that encrypts every environment, and the passphrase protects that key. If you forget the passphrase, the vault can't be opened.

### The Vault

The vault is a folder of encrypted files, `~/.envbro` by default, and envbro never sends it anywhere. Several `envbro` processes can use it at once.

The contents of your env files are encrypted. Project names, environment names and filenames are not. envbro refuses contents that were changed or swapped, but it can't tell if someone who can write to the folder puts back an older version of it.

To move a vault to another machine, copy the whole folder.

### Vaults From Older Versions

Older versions of envbro kept the vault in an [Iroh](https://iroh.computer) database (`iroh-data`), which this version can't open. envbro tells you when it finds one. Register your env files again to start a new vault in the same folder. envbro leaves the old files (`iroh-data` and `manifest.json`) as they are, so you can delete them once you don't need them.

### Environment Variables

* `ENVBRO_PASSPHRASE`: use this passphrase instead of prompting for one.
* `ENVBRO_ROOT`: keep the vault in this directory instead of `~/.envbro`.

**Troubleshooting**
-----------------

If you encounter any issues, please refer to the [Issues](https://github.com/nicolasLuduena/envbro/issues) page on GitHub.

That's it! With EnvBro, managing your environment files has never been easier. Give it a try and see how much time you can save!
