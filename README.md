# Agentwall

Protect your system from destructive AI agent actions.

> [!WARNING]
> **Under active rebuild. Do not install the current version on a machine you rely on.**
>
> The current release (0.2.x) adds a hook to your `~/.bashrc` / `~/.zshrc` that can block **every** command in your terminal, and its file watcher can terminate AI agent processes (Claude Code, Cursor, VS Code extensions) across your whole system. A safer version is in progress.
>
> **If your terminal is already stuck:** open a clean shell with `bash --norc --noprofile` (or `zsh -f`), then delete everything between `# >>> agentfirewall >>>` and `# <<< agentfirewall <<<` in your `~/.bashrc` or `~/.zshrc`.

When AI agents like Claude Code, Cursor, or Copilot run on your machine, they can delete files, overwrite code, or leak data. Agentwall blocks dangerous actions before they happen.

---

## Install

```bash
pip install agentwall
```

---

## Usage

**Protect a project:**
```bash
cd your-project
agentfirewall protect
```

Then activate the hook in your current terminal:
```bash
source ~/.bashrc  # or ~/.zshrc
```

**Check it's working:**
```bash
agentfirewall status
```

**Stop protection:**
```bash
agentfirewall unprotect
```

---

## What it does

- **Blocks dangerous terminal commands** before they run (`rm -rf /`, `git reset --hard`, etc.)
- **Monitors your files** in real time and kills the agent if it touches protected files
- **Logs everything** to `.agentfirewall/logs/firewall.log`

---

## Presets

```bash
agentfirewall protect --preset standard     # default — blocks common dangerous commands
agentfirewall protect --preset strict       # blocks more, no sandbox escape
agentfirewall protect --preset permissive   # warns only, never blocks
```

---

## Requirements

- Python 3.10+
- Linux or macOS (Windows: use WSL)

---

## Optional: deeper protection (Linux/macOS only)

Install the FUSE sandbox for OS-level blocking:

```bash
# Ubuntu/Debian
sudo apt install fuse3 libfuse-dev
pip install agentwall[sandbox]

# macOS
brew install macfuse
pip install agentwall[sandbox]

# Then run inside the sandbox
agentfirewall sandbox python your_agent.py
```

---

## License

MIT
