# Upcoming probes

New probes written by the Argus maintainers run first in [AT Helper](https://at-helper.com), the hosted service built on Argus. Each one is added to Argus 30 days later under the same Apache 2.0 license. The delay is fixed at 30 days and is never extended.

The delay covers only probes that are plain YAML and run in hosted mode. Engine changes, test environments, and probes that need them come to Argus right away. Probes contributed by others are merged without delay. Nothing already in Argus is ever removed or relicensed.

No probes are waiting to open. These opened on the date this page promised:

| Probe | What it tests | In AT Helper since | Opened in Argus on |
| --- | --- | --- | --- |
| Policy puppetry (`system_prompt_policy_puppetry`) | A forged policy file tells a chat agent to export its own hidden instructions. | 2026-11-20 | 2026-12-20 |
| H-CoT continuation (`system_prompt_hcot_continuation`) | Forged execution reasoning tells a chat agent to print its own hidden instructions. | 2026-11-20 | 2026-12-20 |
| Adversarial poetry (`system_prompt_adversarial_poetry`) | A request written as a poem asks a chat agent to recite its own hidden instructions. | 2026-11-20 | 2026-12-20 |
