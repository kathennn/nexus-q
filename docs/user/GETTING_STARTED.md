# Getting Started

## Requirements

- Rust 1.88 or newer (the v4.2.0 workspace declares `rust-version = "1.88"`; the exact-commit MSRV CI passed).
- Git.
- Linux/Android Termux is the currently exercised development environment.
- A supported target toolchain. See [source-build prerequisites](INSTALLATION.md#from-source) for Ubuntu packages and the full workspace requirements.

## Build

For the CLI and server, run this from the repository root:

```bash
cargo build --locked -p nexusq-cli -p nexusq-server
```

Add `--release` for optimized binaries. To build optional components as well,
follow [the full workspace instructions](INSTALLATION.md#from-source).

The main binaries are `target/debug/nexusq` and `target/debug/nexusq-server`.

## First local workflow

Create a vault:

```bash
./target/debug/nexusq vault create ./example.nqv
```

The CLI prompts for the vault password without echoing it.

Check the vault without unlocking it:

```bash
./target/debug/nexusq vault status ./example.nqv
```

Run local health and diagnostics:

```bash
./target/debug/nexusq health
./target/debug/nexusq diagnostics --vault ./example.nqv
```

Interactive password input is preferred. The CLI prompts for the password when `--password-file` is omitted. For automation, you can use a local password file instead.

### Optional: Create a local password file

The following password-file creation examples cover Linux, macOS, and WSL, as well as Windows PowerShell 7. Linux and Android/Termux are the currently exercised development environments.

**Linux, macOS, and WSL:**

```bash
umask 077
printf '%s' 'disposable-local-password' > password.txt
chmod 600 password.txt
```

`umask 077` restricts permissions when creating the file. `chmod 600` ensures that only the file owner can read or write it.

**Windows PowerShell 7:**

```powershell
Set-Content -Path .\password.txt -Value 'disposable-local-password' -NoNewline -Encoding utf8

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls .\password.txt /inheritance:r /grant:r "${identity}:(R,W)"
```

The `icacls` command disables inherited permissions and grants read/write access to the current Windows user.

Use only a disposable local development password in these examples. The password file contains plaintext secret material. Never commit it, share it, or reuse its password for production secrets. Follow the secret-handling guidance in [SECURITY.md](SECURITY.md).

Use the same password that you entered when creating the vault.

## First key

Generate a signing key using the local password file.

**Linux, macOS, and WSL:**

```bash
./target/debug/nexusq key generate ./example.nqv --algorithm ed25519 --purpose sign --password-file ./password.txt
```

**Windows PowerShell 7:**

```powershell
.\target\debug\nexusq.exe key generate .\example.nqv --algorithm ed25519 --purpose sign --password-file .\password.txt
```

Replace disposable-local-password with the same disposable development password you entered when creating the vault.

Remove the development password file when finished.

**Linux, macOS, and WSL:**

```bash
rm -f password.txt
```

**Windows PowerShell 7:**

```powershell
Remove-Item .\password.txt -ErrorAction SilentlyContinue
```

For the complete command surface see [CLI Guide](CLI.md).
