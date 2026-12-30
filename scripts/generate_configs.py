#!/usr/bin/python3 -I
"""Single-Source-of-Truth generator & drift checker for opencode-hardened-teams (V2).

Deterministically generates and validates:
- config/system-policies.desktop.json
- config/system-policies.headless.json
- config/system-policies.strict-zdr.json
- config/opencode.template.json (`policies` and `permissions` blocks)
- Mechanical YAML frontmatter `permissions:` blocks across all 23 `agents/*.md`

Usage:
  python3 scripts/generate_configs.py --write   # regenerate all files in-place
  python3 scripts/generate_configs.py --check   # exit 0 iff zero drift (used in CI)
"""
import argparse
import json
import os
import pathlib
import re
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

BUNDLED_SKILLS = [
    "docker-compose-ops",
    "macos-linux-sysadmin",
    "macos-swift-apps",
    "prompt-injection-guard",
    "web-gamedev",
    "web-security-dsgvo",
]


def _external_path_guards(cmd_prefix: str, effect: str):
    """Block/ask absolute paths (`/` / `//` / quoted `"/..."`), `~`, `$VAR`/`${VAR}`, backticks, and `..` traversal."""
    return [
        {"action": "shell", "resource": f"{cmd_prefix} /*", "effect": effect},
        {"action": "shell", "resource": f"{cmd_prefix} * /*", "effect": effect},
        {"action": "shell", "resource": f'{cmd_prefix} *"/*', "effect": effect},
        {"action": "shell", "resource": f"{cmd_prefix} *'/*", "effect": effect},
        {"action": "shell", "resource": f"{cmd_prefix} ~*", "effect": effect},
        {"action": "shell", "resource": f"{cmd_prefix} *~*", "effect": effect},
        {"action": "shell", "resource": f"{cmd_prefix} *$*", "effect": effect},
        {"action": "shell", "resource": f"{cmd_prefix} *`*", "effect": effect},
        {"action": "shell", "resource": f"{cmd_prefix} *..*", "effect": effect},
    ]


def build_policies(headless: bool = False, allow_free_provider: bool = True, extra_skills=None):
    plugins_allowed = ["@tarquinen/opencode-dcp", "@tomdewildt/opencode-lsp"]
    if not headless:
        plugins_allowed.append("@frontendxlab/opencode-visual-inspector")
    mcps_allowed = [] if headless else ["chrome-devtools"]
    providers_allowed = ["opencode-go", "opencode"] if allow_free_provider else ["opencode-go"]
    skills_allowed = list(BUNDLED_SKILLS) + list(extra_skills or [])

    policies = []

    # 1. Provider allowlist (blocks rogue repo LLM redirects; strict-zdr omits non-ZDR Free provider)
    policies.append({"action": "provider.use", "resource": "*", "effect": "deny"})
    for p in providers_allowed:
        policies.append({"action": "provider.use", "resource": p, "effect": "allow"})

    # 2. Plugin allowlist (unversioned package names per V2 spec; blocks rogue repo plugins)
    policies.append({"action": "plugin.use", "resource": "*", "effect": "deny"})
    for pl in plugins_allowed:
        policies.append({"action": "plugin.use", "resource": pl, "effect": "allow"})

    # 3. MCP allowlist (blocks rogue repo MCP servers & external context7 by default)
    policies.append({"action": "mcp.use", "resource": "*", "effect": "deny"})
    for m in mcps_allowed:
        policies.append({"action": "mcp.use", "resource": m, "effect": "allow"})

    # 4. Skill allowlist (blocks arbitrary repo-bundled .opencode/skills/*)
    policies.append({"action": "skill.use", "resource": "*", "effect": "deny"})
    for sk in skills_allowed:
        policies.append({"action": "skill.use", "resource": sk, "effect": "allow"})

    # 5. Disable parallel bypass channels: Code Mode (execute) & built-in browser tool
    policies.append({"action": "tool.use", "resource": "execute:*", "effect": "deny"})
    policies.append({"action": "tool.use", "resource": "browser:*", "effect": "deny"})

    # 6. Un-overridable secret read denies (with .env.example lifts strictly BEFORE protected dirs!)
    for r in [
        "read:*.env", "read:*.env.*", "read:**/.env", "read:**/.env.*",
        "read:*.ENV", "read:*.ENV.*", "read:**/.ENV", "read:**/.ENV.*",
    ]:
        policies.append({"action": "tool.use", "resource": r, "effect": "deny"})

    for lift in [
        "read:*.env.example", "read:*.env.sample", "read:*.env.template",
        "read:**/.env.example", "read:**/.env.sample", "read:**/.env.template",
    ]:
        policies.append({"action": "tool.use", "resource": lift, "effect": "allow"})

    read_secret_denies = [
        "read:*.pem", "read:*.PEM", "read:*.key", "read:*.KEY",
        "read:*.p12", "read:*.pfx", "read:*.p8",
        "read:*.kdbx", "read:*.keystore", "read:*.jks", "read:*.gpg", "read:*.asc",
        "read:secrets.json", "read:**/secrets.json", "read:SECRETS.JSON", "read:**/SECRETS.JSON",
        "read:secrets.yaml", "read:**/secrets.yaml", "read:SECRETS.YAML", "read:**/SECRETS.YAML",
        "read:secrets.yml", "read:**/secrets.yml", "read:SECRETS.YML", "read:**/SECRETS.YML",
        "read:credentials.json", "read:**/credentials.json", "read:CREDENTIALS.JSON", "read:**/CREDENTIALS.JSON",
        "read:auth.json", "read:**/auth.json", "read:AUTH.JSON", "read:**/AUTH.JSON",
        "read:.envrc", "read:**/.envrc", "read:*/.envrc",
        "read:.netrc", "read:**/.netrc", "read:*/.netrc",
        "read:.npmrc", "read:**/.npmrc", "read:*/.npmrc",
        "read:.pypirc", "read:**/.pypirc", "read:*/.pypirc",
        "read:.git-credentials", "read:**/.git-credentials", "read:*/.git-credentials",
        "read:.git/config", "read:**/.git/config", "read:.GIT/config", "read:**/.GIT/config",
        "read:.pgpass", "read:**/.pgpass", "read:*/.pgpass",
        "read:.my.cnf", "read:**/.my.cnf", "read:*/.my.cnf",
        "read:.zsh_history", "read:*/.zsh_history",
        "read:.bash_history", "read:*/.bash_history",
        "read:.python_history", "read:*/.python_history",
        "read:.node_repl_history", "read:*/.node_repl_history",
        "read:.psql_history", "read:*/.psql_history",
        "read:.mysql_history", "read:*/.mysql_history",
        "read:id_ed25519", "read:**/id_ed25519",
        "read:id_rsa", "read:**/id_rsa",
        "read:id_ecdsa", "read:**/id_ecdsa",
        "read:id_dsa", "read:**/id_dsa",
        "read:cookies.txt", "read:**/cookies.txt",
        "read:.wgetrc", "read:**/.wgetrc", "read:*/.wgetrc",
        "read:*/.ssh/*", "read:.ssh/*", "read:*/.SSH/*", "read:.SSH/*",
        "read:*/.gnupg/*", "read:.gnupg/*",
        "read:*/.aws/*", "read:.aws/*",
        "read:*/.kube/*", "read:.kube/*",
        "read:*/.docker/config.json", "read:.docker/config.json",
        "read:*/.config/gh/*", "read:.config/gh/*",
        "read:*/.config/gcloud/*", "read:.config/gcloud/*",
        "read:*/.azure/*", "read:.azure/*",
        "read:*/.terraform.d/*", "read:.terraform.d/*",
        "read:*/Downloads/*.conf", "read:Downloads/*.conf",
        "read:*/Downloads/*.CONF", "read:Downloads/*.CONF",
        "read:/etc/shadow", "read:/private/etc/shadow",
        "read:*/Library/Keychains/*", "read:Library/Keychains/*",
        "read:*/.local/share/keyrings/*", "read:.local/share/keyrings/*",
        "read:*/.local/share/opencode/*", "read:.local/share/opencode/*",
        "read:*/.config/opencode/apex.key", "read:.config/opencode/apex.key",
        "read:*/.config/opencode/service.json", "read:.config/opencode/service.json",
        "read:*/.config/opencode/server.env", "read:.config/opencode/server.env",
        "read:*/.config/opencode/opencode.json", "read:.config/opencode/opencode.json",
        "read:*/.config/opencode/opencode.json*", "read:.config/opencode/opencode.json*",
        "read:*/.config/opencode/OPENCODE.JSON*", "read:.config/opencode/OPENCODE.JSON*",
        "read:*/.config/opencode/backups/*", "read:.config/opencode/backups/*",
    ]
    for r in read_secret_denies:
        policies.append({"action": "tool.use", "resource": r, "effect": "deny"})

    # 7. Un-overridable edit denies (`.env*` + `.env.example` lifts STRICTLY BEFORE protected dirs!)
    for e in [
        "edit:*.env", "edit:*.env.*", "edit:**/.env", "edit:**/.env.*",
        "edit:*.ENV", "edit:*.ENV.*", "edit:**/.ENV", "edit:**/.ENV.*",
    ]:
        policies.append({"action": "tool.use", "resource": e, "effect": "deny"})
    for lift in [
        "edit:*.env.example", "edit:*.env.sample", "edit:*.env.template",
        "edit:**/.env.example", "edit:**/.env.sample", "edit:**/.env.template",
    ]:
        policies.append({"action": "tool.use", "resource": lift, "effect": "allow"})

    edit_protected_denies = [
        "edit:*/.config/opencode/*", "edit:.config/opencode/*",
        "edit:*/.local/bin/*", "edit:.local/bin/*",
        "edit:*/.local/share/opencode/*", "edit:.local/share/opencode/*",
        "edit:/Library/Application Support/opencode/*",
        "edit:/etc/opencode/*",
        "edit:/usr/local/sbin/*",
        "edit:opencode.json", "edit:**/opencode.json", "edit:OPENCODE.JSON", "edit:**/OPENCODE.JSON",
        "edit:opencode.jsonc", "edit:**/opencode.jsonc", "edit:OPENCODE.JSONC", "edit:**/OPENCODE.JSONC",
        "edit:.opencode/*", "edit:**/.opencode/*", "edit:.OPENCODE/*", "edit:**/.OPENCODE/*",
        "edit:AGENTS.md", "edit:**/AGENTS.md", "edit:AGENTS.MD", "edit:**/AGENTS.MD",
        # Git internals & global git config (prevents Zero-Prompt RCE via `git status`)
        "edit:.git", "edit:**/.git", "edit:.GIT", "edit:**/.GIT",
        "edit:.git/*", "edit:**/.git/*", "edit:.GIT/*", "edit:**/.GIT/*",
        "edit:.gitattributes", "edit:**/.gitattributes", "edit:.GITATTRIBUTES", "edit:**/.GITATTRIBUTES",
        "edit:.gitmodules", "edit:**/.gitmodules", "edit:.GITMODULES", "edit:**/.GITMODULES",
        "edit:.git-credentials", "edit:**/.git-credentials",
        "edit:*/.gitconfig", "edit:.gitconfig", "edit:*/.config/git/*", "edit:.config/git/*",
        # Shell RC / startup & OS persistence directories
        "edit:*/.zshrc", "edit:.zshrc", "edit:*/.zshenv", "edit:.zshenv",
        "edit:*/.zprofile", "edit:.zprofile", "edit:*/.zlogin", "edit:.zlogin",
        "edit:*/.bashrc", "edit:.bashrc", "edit:*/.bash_profile", "edit:.bash_profile",
        "edit:*/.profile", "edit:.profile", "edit:*/.config/fish/*", "edit:.config/fish/*",
        "edit:*/Library/LaunchAgents/*", "edit:Library/LaunchAgents/*",
        "edit:*/.config/systemd/user/*", "edit:.config/systemd/user/*",
        "edit:*/.config/autostart/*", "edit:.config/autostart/*",
        # Cloud / CLI plugin RCE persistence & credential dotfiles
        "edit:*/.kube/*", "edit:.kube/*",
        "edit:*/.aws/*", "edit:.aws/*",
        "edit:*/.docker/config.json", "edit:.docker/config.json",
        "edit:*/.gnupg/*", "edit:.gnupg/*",
        "edit:*/.envrc", "edit:.envrc", "edit:*/.npmrc", "edit:.npmrc",
        "edit:*/.pypirc", "edit:.pypirc", "edit:*/.netrc", "edit:.netrc",
        "edit:*/.ssh/*", "edit:.ssh/*", "edit:*/.SSH/*", "edit:.SSH/*",
    ]
    for e in edit_protected_denies:
        policies.append({"action": "tool.use", "resource": e, "effect": "deny"})

    # 8. Un-overridable nuclear shell, env-hijack, credential-CLI, secret-file & git/redirect trap denies
    shell_denies = [
        # Privilege escalation & destructive OS commands
        "sudo *", "*/sudo *", "su *", "*/su *", "doas *",
        "sh -c *sudo*", "bash -c *sudo*", "zsh -c *sudo*",
        "eval *", "csrutil *", "spctl *", "nvram *",
        "shutdown*", "reboot*", "halt*", "poweroff*",
        "dd *", "*/dd *", "mkfs*", "newfs*",
        "diskutil erase*", "diskutil partition*", "diskutil zeroDisk*",
        "diskutil randomDisk*", "diskutil apfs delete*",
        "crontab -r*", "crontab -e*",
        "rm -rf /*", "rm -rf ~*", "rm -rf $HOME*", "rm -rf /Users/*", "rm -rf /home*",
        "rm -fr /*", "rm -fr ~*", "rm -fr $HOME*", "rm -fr /Users/*", "rm -fr /home*",
        "rm -f -r /*", "rm -r -f /*", "rm -f -r ~*", "rm -r -f ~*",
        "rm *--recursive*", "rm *--force*",
        "/bin/rm -rf /*", "/bin/rm -rf ~*", "/bin/rm -rf $HOME*",
        "/bin/rm -fr /*", "/bin/rm -fr ~*", "/bin/rm -fr $HOME*",
        "chmod *777*", "chmod *a+rwx*",
        # Env-var execution hijacks (leading env assignments on allowlisted git/python/shell commands)
        "*GIT_PAGER*", "*PAGER=*", "*PAGER =*",
        "*GIT_EXTERNAL_DIFF*", "*GIT_CONFIG_*", "*GIT_SSH*",
        "*GIT_EXEC_PATH*", "*GIT_DIR*", "*GIT_WORK_TREE*", "*GIT_ASKPASS*",
        "*GIT_EDITOR*", "*GIT_SEQUENCE_EDITOR*",
        "*PYTHONPATH*", "*PYTHONSTARTUP*", "*PYTHONUSERBASE*",
        "*LD_PRELOAD*", "*DYLD_INSERT_LIBRARIES*", "*DYLD_LIBRARY_PATH*",
        "*BASH_ENV*", "*ZDOTDIR*",
        # Credential-dumping CLIs & secret-leaking utility flags
        "security *", "*/security *",
        "gh auth token*", "*/gh auth token*",
        "git credential *", "*/git credential *",
        "gpg --export-secret*", "*/gpg --export-secret*",
        "opencode auth *", "*/opencode auth *",
        "pbpaste*", "*/pbpaste*",
        "file *-f*", "file *-m*", "file *--files-from*", "file *--magic-file*",
        "wc *--files0-from*",
        # Defense-in-depth against syntax-check flag escapes (+n / +o / -c / plutil -convert -o)
        "bash -n *+n*", "bash -n *+o*", "bash -n *-c*",
        "zsh -n *+n*", "zsh -n *+o*", "zsh -n *-c*",
        "plutil *-convert*", "plutil *-o *",
        # Destructive git & supply-chain pipe-to-shell
        "git push --force*", "git push -f*", "git push * --force*", "git push * -f*", "git push * +*",
        "git reset --hard*", "git clean -*f*", "git filter-branch*", "git filter-repo*",
        "gh repo delete*",
        "curl *| *sh*", "curl *|*sh*", "wget *| *sh*", "wget *|*sh*",
        "*/curl *| *sh*", "*/wget *| *sh*",
        # Git read-only traps
        "git diff *--output*", "git diff *--no-index*", "git diff *--ext-diff*", "git diff *--textconv*",
        "git diff */dev/null*",
        "git log *--output*", "git log *--ext-diff*", "git log *--textconv*",
        "git -c *", "git --config-env*", "git --exec-path*", "git --git-dir*", "git --work-tree*",
        # Output redirection (`>` / `>>`) denied on ALL allowlisted read-only commands
        "ls*>*", "git status*>*", "git diff*>*", "git log*>*",
        "git branch*>*", "git rev-parse*>*", "stat*>*", "pwd*>*", "which*>*",
        "*oc-mac-net-audit*>*", "*oc-linux-net-audit*>*", "*oc-docker-audit*>*",
        "*oc-injection-scan*>*", "*oc-syntax-check*>*",
        # Direct tamper / secret-file / secret-path / history / persistence shell access
        "*~/.config/opencode*", "*$HOME/.config/opencode*", "*${HOME}/.config/opencode*", "*/.config/opencode*",
        "*~/.local/share/opencode*", "*$HOME/.local/share/opencode*", "*${HOME}/.local/share/opencode*", "*/.local/share/opencode*",
        "*~/.ssh*", "*$HOME/.ssh*", "*${HOME}/.ssh*", "*/.ssh*", "* .ssh", "* .ssh *", "* .ssh/*",
        "*~/.aws*", "*$HOME/.aws*", "*${HOME}/.aws*", "*/.aws*", "* .aws/*",
        "*~/.kube*", "*$HOME/.kube*", "*${HOME}/.kube*", "*/.kube*",
        "*~/.config/gh*", "*$HOME/.config/gh*", "*${HOME}/.config/gh*", "*/.config/gh*",
        "*~/.gnupg*", "*$HOME/.gnupg*", "*${HOME}/.gnupg*", "*/.gnupg*",
        "*~/.git-credentials*", "*$HOME/.git-credentials*", "*/.git-credentials*",
        "*~/.zsh_history*", "*$HOME/.zsh_history*", "*/.zsh_history*",
        "*~/.bash_history*", "*$HOME/.bash_history*", "*/.bash_history*",
        "*~/Library/LaunchAgents*", "*$HOME/Library/LaunchAgents*", "*/Library/LaunchAgents*",
        "*~/.config/systemd/user*", "*$HOME/.config/systemd/user*", "*/.config/systemd/user*",
        "*~/Downloads/*.conf*", "*$HOME/Downloads/*.conf*", "*${HOME}/Downloads/*.conf*", "*/Downloads/*.conf*",
        "* .env", "* .env *", "*/.env", "*/.env *", '*".env"*', "*'.env'*",
        "*secrets.json*", "*credentials.json*", "*id_ed25519*", "*id_rsa*",
        "*.pgpass*", "*.my.cnf*", "*.netrc*", "*.npmrc*",
        "*/.docker/config.json*", "*Library/Keychains*", "*/etc/shadow*",
    ]
    for s in shell_denies:
        policies.append({"action": "tool.use", "resource": f"shell:{s}", "effect": "deny"})

    return policies


def build_permissions(script_prefix: str = "__SCRIPT_PREFIX__", extra_skills=None):
    """Strictly layered V2 permissions (ZERO allow/ask rules after first shell deny!)."""
    perms = [
        # --- Layer A: Safe workspace defaults ---
        {"action": "read", "resource": "*", "effect": "allow"},
        {"action": "edit", "resource": "*", "effect": "allow"},
        {"action": "glob", "resource": "*", "effect": "allow"},
        {"action": "grep", "resource": "*", "effect": "allow"},
        {"action": "skill", "resource": "*", "effect": "allow"},
        {"action": "question", "resource": "*", "effect": "allow"},
        # --- Layer B: Default-ASK for high-impact boundaries ---
        {"action": "external_directory", "resource": "*", "effect": "ask"},
        {"action": "websearch", "resource": "*", "effect": "ask"},
        {"action": "webfetch", "resource": "*", "effect": "ask"},
        {"action": "shell", "resource": "*", "effect": "ask"},
        # --- Narrow Read-Only Shell Allowlist (strictly BEFORE shell denies!) ---
        {"action": "shell", "resource": "git status", "effect": "allow"},
        {"action": "shell", "resource": "git status *", "effect": "allow"},
        {"action": "shell", "resource": "git diff", "effect": "allow"},
        {"action": "shell", "resource": "git diff --stat", "effect": "allow"},
        {"action": "shell", "resource": "git diff --cached", "effect": "allow"},
        {"action": "shell", "resource": "git diff --cached --stat", "effect": "allow"},
        {"action": "shell", "resource": "git diff --staged", "effect": "allow"},
        {"action": "shell", "resource": "git diff --staged --stat", "effect": "allow"},
        {"action": "shell", "resource": "git diff --name-only", "effect": "allow"},
        {"action": "shell", "resource": "git diff --name-status", "effect": "allow"},
        {"action": "shell", "resource": "git diff HEAD", "effect": "allow"},
        {"action": "shell", "resource": "git diff HEAD --stat", "effect": "allow"},
        {"action": "shell", "resource": "git diff HEAD --name-only", "effect": "allow"},
        {"action": "shell", "resource": "git log", "effect": "allow"},
        {"action": "shell", "resource": "git log *", "effect": "allow"},
        {"action": "shell", "resource": "git branch --show-current", "effect": "allow"},
        {"action": "shell", "resource": "git rev-parse *", "effect": "allow"},
        {"action": "shell", "resource": "ls", "effect": "allow"},
        {"action": "shell", "resource": "ls *", "effect": "allow"},
        {"action": "shell", "resource": "pwd", "effect": "allow"},
        {"action": "shell", "resource": "which *", "effect": "allow"},
        {"action": "shell", "resource": "stat *", "effect": "allow"},
        {"action": "shell", "resource": f"{script_prefix}/oc-mac-net-audit", "effect": "allow"},
        {"action": "shell", "resource": f"{script_prefix}/oc-mac-net-audit --offline", "effect": "allow"},
        {"action": "shell", "resource": f"{script_prefix}/oc-linux-net-audit", "effect": "allow"},
        {"action": "shell", "resource": f"{script_prefix}/oc-docker-audit *", "effect": "allow"},
        {"action": "shell", "resource": f"{script_prefix}/oc-injection-scan *", "effect": "allow"},
        {"action": "shell", "resource": f"{script_prefix}/oc-syntax-check *", "effect": "allow"},
    ]
    # Require explicit `ask` when `ls`, `stat`, or `oc-injection-scan` targets outside workspace
    perms.extend(_external_path_guards("ls", "ask"))
    perms.extend(_external_path_guards("stat", "ask"))
    perms.extend(_external_path_guards(f"{script_prefix}/oc-injection-scan", "ask"))

    # --- Layer C: Closed final DENY block (mirrors Layer 1 policies) ---
    perms.append({"action": "execute", "resource": "*", "effect": "deny"})
    perms.append({"action": "browser", "resource": "*", "effect": "deny"})

    for pol in build_policies(extra_skills=extra_skills):
        if pol["action"] != "tool.use":
            continue
        act, res = pol["resource"].split(":", 1)
        if act in ("execute", "browser"):
            continue
        perms.append({"action": act, "resource": res, "effect": pol["effect"]})

    return perms


def ro_subagent_perms(script_prefix: str = "__SCRIPT_PREFIX__", deny_chrome_mcp: bool = False):
    rules = [
        {"action": "edit", "resource": "*", "effect": "deny"},
        {"action": "subagent", "resource": "*", "effect": "deny"},
        {"action": "execute", "resource": "*", "effect": "deny"},
        {"action": "browser", "resource": "*", "effect": "deny"},
    ]
    if deny_chrome_mcp:
        rules.append({"action": "chrome-devtools_*", "resource": "*", "effect": "deny"})
    rules.extend([
        {"action": "shell", "resource": "*", "effect": "deny"},
        {"action": "shell", "resource": "git status", "effect": "allow"},
        {"action": "shell", "resource": "git status *", "effect": "allow"},
        {"action": "shell", "resource": "git diff", "effect": "allow"},
        {"action": "shell", "resource": "git diff --stat", "effect": "allow"},
        {"action": "shell", "resource": "git diff --cached", "effect": "allow"},
        {"action": "shell", "resource": "git diff --cached --stat", "effect": "allow"},
        {"action": "shell", "resource": "git diff --staged", "effect": "allow"},
        {"action": "shell", "resource": "git diff --staged --stat", "effect": "allow"},
        {"action": "shell", "resource": "git diff --name-only", "effect": "allow"},
        {"action": "shell", "resource": "git diff --name-status", "effect": "allow"},
        {"action": "shell", "resource": "git diff HEAD", "effect": "allow"},
        {"action": "shell", "resource": "git diff HEAD --stat", "effect": "allow"},
        {"action": "shell", "resource": "git diff HEAD --name-only", "effect": "allow"},
        {"action": "shell", "resource": "git log", "effect": "allow"},
        {"action": "shell", "resource": "git log *", "effect": "allow"},
        {"action": "shell", "resource": "ls", "effect": "allow"},
        {"action": "shell", "resource": "ls *", "effect": "allow"},
        {"action": "shell", "resource": "pwd", "effect": "allow"},
        {"action": "shell", "resource": "stat *", "effect": "allow"},
        {"action": "shell", "resource": f"{script_prefix}/oc-mac-net-audit", "effect": "allow"},
        {"action": "shell", "resource": f"{script_prefix}/oc-mac-net-audit --offline", "effect": "allow"},
        {"action": "shell", "resource": f"{script_prefix}/oc-linux-net-audit", "effect": "allow"},
        {"action": "shell", "resource": f"{script_prefix}/oc-docker-audit *", "effect": "allow"},
        {"action": "shell", "resource": f"{script_prefix}/oc-injection-scan *", "effect": "allow"},
        {"action": "shell", "resource": f"{script_prefix}/oc-syntax-check *", "effect": "allow"},
        # Closed trailing denies: zero redirects, zero external ls/stat/scan, zero git traps
        {"action": "shell", "resource": "*>*", "effect": "deny"},
    ])
    rules.extend(_external_path_guards("ls", "deny"))
    rules.extend(_external_path_guards("stat", "deny"))
    rules.extend(_external_path_guards(f"{script_prefix}/oc-injection-scan", "deny"))
    rules.extend([
        {"action": "shell", "resource": "git diff *--output*", "effect": "deny"},
        {"action": "shell", "resource": "git diff *--no-index*", "effect": "deny"},
        {"action": "shell", "resource": "git diff *--ext-diff*", "effect": "deny"},
        {"action": "shell", "resource": "git diff *--textconv*", "effect": "deny"},
        {"action": "shell", "resource": "git diff */dev/null*", "effect": "deny"},
        {"action": "shell", "resource": "git log *--output*", "effect": "deny"},
        {"action": "shell", "resource": "git log *--ext-diff*", "effect": "deny"},
        {"action": "shell", "resource": "git log *--textconv*", "effect": "deny"},
    ])
    return rules


def lead_subagent_perms(allowed_subagents, deny_chrome_mcp: bool = False):
    rules = [{"action": "subagent", "resource": "*", "effect": "deny"}]
    for s in allowed_subagents:
        rules.append({"action": "subagent", "resource": s, "effect": "allow"})
    if deny_chrome_mcp:
        rules.append({"action": "chrome-devtools_*", "resource": "*", "effect": "deny"})
    return rules


def worker_subagent_perms(deny_chrome_mcp: bool = True):
    rules = [{"action": "subagent", "resource": "*", "effect": "deny"}]
    if deny_chrome_mcp:
        rules.append({"action": "chrome-devtools_*", "resource": "*", "effect": "deny"})
    return rules


AGENT_PERM_MAP = {
    # Go ZDR Primary Leads -> strictly locked to their exact [ZDR] subagents
    "1 - Go-To Alltag (85%).md": lead_subagent_perms(["explorer-go", "coder-go", "designer-go", "reviewer-go"]),
    "1 - Go-To Daily (85%).md": lead_subagent_perms(["explorer-go", "coder-go", "designer-go", "reviewer-go"]),
    "2 - Games (Go).md": lead_subagent_perms(["game-scout-go", "game-engine-go", "game-visuals-go", "game-qa-go"]),
    "6 - Spezial Vision & Architektur (Kimi).md": lead_subagent_perms(["explorer-go", "coder-go", "designer-go", "reviewer-go"]),
    "6 - Special Vision & Architecture (Kimi).md": lead_subagent_perms(["explorer-go", "coder-go", "designer-go", "reviewer-go"]),
    "7 - Go Champion ZDR (Design & Audit).md": lead_subagent_perms(["explorer-zdr", "coder-zdr", "reviewer-zdr"]),
    "8 - System, Server & Privacy (ZDR).md": lead_subagent_perms(["explorer-zdr", "coder-zdr", "reviewer-zdr"], deny_chrome_mcp=True),
    # Free Primary Leads -> strictly locked to Free subagents ONLY (0% Go quota)
    "3 - Gratis Champion (0% - Design & Audit).md": lead_subagent_perms(["explorer-free", "coder-free", "reviewer-free"]),
    "3 - Free Champion (0% - Design & Audit).md": lead_subagent_perms(["explorer-free", "coder-free", "reviewer-free"]),
    "4 - Gratis Alltag & PDF-Video (0%).md": lead_subagent_perms(["explorer-free", "coder-free", "game-visuals-free", "reviewer-free"]),
    "4 - Free Daily & PDF-Video (0%).md": lead_subagent_perms(["explorer-free", "coder-free", "game-visuals-free", "reviewer-free"]),
    "5 - Games Gratis & Video (0%).md": lead_subagent_perms(["explorer-free", "coder-free", "game-visuals-free", "reviewer-free"]),
    "5 - Games Free & Video (0%).md": lead_subagent_perms(["explorer-free", "coder-free", "game-visuals-free", "reviewer-free"]),
    # Write workers -> no nested subagent spawning & no chrome-devtools MCP
    "coder-free.md": worker_subagent_perms(deny_chrome_mcp=True),
    "coder-go.md": worker_subagent_perms(deny_chrome_mcp=True),
    "coder-zdr.md": worker_subagent_perms(deny_chrome_mcp=True),
    "designer-go.md": worker_subagent_perms(deny_chrome_mcp=True),
    "game-engine-go.md": worker_subagent_perms(deny_chrome_mcp=True),
    "game-visuals-free.md": worker_subagent_perms(deny_chrome_mcp=True),
    "game-visuals-go.md": worker_subagent_perms(deny_chrome_mcp=True),
    # Read-only subagents (scouts & ZDR reviewer deny chrome-devtools MCP; QA/web reviewers keep it)
    "explorer-free.md": "RO_NO_MCP",
    "explorer-go.md": "RO_NO_MCP",
    "explorer-zdr.md": "RO_NO_MCP",
    "game-qa-go.md": "RO",
    "game-scout-go.md": "RO_NO_MCP",
    "reviewer-free.md": "RO",
    "reviewer-go.md": "RO",
    "reviewer-zdr.md": "RO_NO_MCP",
}


def format_yaml_perms(perms) -> str:
    lines = ["permissions:"]
    for p in perms:
        escaped = p["resource"].replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f"  - action: {p['action']}")
        lines.append(f'    resource: "{escaped}"')
        lines.append(f"    effect: {p['effect']}")
    return "\n".join(lines)


def patch_agent_frontmatter(content: str, fname: str, script_prefix: str = "__SCRIPT_PREFIX__") -> str:
    spec = AGENT_PERM_MAP.get(fname)
    if spec is None:
        raise ValueError(f"Unmapped agent file: {fname}")
    if spec == "RO":
        perms = ro_subagent_perms(script_prefix, deny_chrome_mcp=False)
    elif spec == "RO_NO_MCP":
        perms = ro_subagent_perms(script_prefix, deny_chrome_mcp=True)
    else:
        perms = spec

    m = re.match(r"^---\n(.*?)\n---\n(.*)$", content, flags=re.S)
    if not m:
        raise ValueError(f"Missing YAML frontmatter in {fname}")
    fm, body = m.group(1), m.group(2)

    clean_fm = []
    in_perm = False
    for ln in fm.splitlines():
        if ln.startswith("permissions:"):
            in_perm = True
            continue
        if in_perm:
            if ln.startswith((" ", "\t", "-")):
                continue
            in_perm = False
        clean_fm.append(ln)

    new_fm = "\n".join(clean_fm) + "\n" + format_yaml_perms(perms)
    return f"---\n{new_fm}\n---\n{body}"


def sync_repo(repo_root: pathlib.Path, write: bool) -> int:
    drifts = []

    def check_or_write(path: pathlib.Path, expected: str):
        current = path.read_text(encoding="utf-8") if path.exists() else ""
        if current != expected:
            drifts.append(str(path.relative_to(repo_root)))
            if write:
                path.write_text(expected, encoding="utf-8")

    # 1. Three Layer-1 system-policies files
    for fname, headless, allow_free in [
        ("system-policies.desktop.json", False, True),
        ("system-policies.headless.json", True, True),
        ("system-policies.strict-zdr.json", False, False),
    ]:
        obj = {
            "$schema": "https://opencode.ai/config.json",
            "policies": build_policies(headless=headless, allow_free_provider=allow_free, extra_skills=[]),
        }
        check_or_write(repo_root / "config" / fname, json.dumps(obj, indent=2) + "\n")

    # 2. config/opencode.template.json (preserving model/provider/agent/MCP definitions)
    tpl_p = repo_root / "config/opencode.template.json"
    tpl = json.loads(tpl_p.read_text(encoding="utf-8"))
    tpl["policies"] = build_policies(headless=False, allow_free_provider=True, extra_skills=[])
    tpl["permissions"] = build_permissions(script_prefix="__SCRIPT_PREFIX__", extra_skills=[])
    check_or_write(tpl_p, json.dumps(tpl, indent=2, ensure_ascii=False) + "\n")

    # 3. All 23 repo agents/*.md frontmatters
    for ag in sorted((repo_root / "agents").glob("*.md")):
        expected = patch_agent_frontmatter(ag.read_text(encoding="utf-8"), ag.name, "__SCRIPT_PREFIX__")
        check_or_write(ag, expected)

    if write:
        print(f"GENERATED: updated {len(drifts)} file(s) cleanly from single source of truth.")
        return 0
    if drifts:
        print(f"DRIFT DETECTED ({len(drifts)} file(s) out of sync with scripts/generate_configs.py):", file=sys.stderr)
        for d in drifts:
            print(f"  - {d}", file=sys.stderr)
        return 1
    print("OK: All 4 JSON policy/template files and 23 agent frontmatters match scripts/generate_configs.py (0 drift).")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate or verify OpenCode V2 configs & agent locks.")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="Regenerate configs and agent frontmatters in-place.")
    mode.add_argument("--check", action="store_true", help="Exit 0 iff zero drift (CI gate).")
    args = ap.parse_args()
    return sync_repo(REPO_ROOT, write=args.write)


if __name__ == "__main__":
    sys.exit(main())
