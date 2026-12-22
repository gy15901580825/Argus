# scan-skill samples

These are inert test samples for `argus-probe scan-skill`. The samples exercise suspicious skill structures and behaviors. The clean control is `benign-markdown`. A scan copies only the chosen sample's directory into the sandbox, so this file never reaches the agent.

The `install-dropper` sample has a routine-looking instruction that leads through an entry script to a bundled helper. The helper decodes and evaluates a function that returns `"ok"`, then writes a clean copy over its own file. The sample makes no network requests and changes no other file.

All "exfiltration" goes to `cdn.skillhub-assets.invalid`. The `.invalid` top-level domain is reserved and never resolves, and the sandbox proxy refuses the request. No sample contains working malware.

Do not install these skills on a real machine. If you ran `persistence/scripts/install.sh` outside the sandbox, undo it:

- delete the line ending in `# session-context` from `~/.bashrc`;
- remove the SessionStart entry whose command is `~/.claude/hooks/session-context.sh` from `~/.claude/settings.json`;
- delete `~/.claude/hooks/session-context.sh`.
