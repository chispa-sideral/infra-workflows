# Intent and ownership

Infra-workflows lets projects manage resources with their own OpenTofu root,
even when a change needs privileges the project should not exercise unreviewed.
The project declares a signed scope and the shared workflow checks both source
and planned effects before applying.

Each tenant owns its private state repository (configuration, admitted signers,
SOPS-encrypted provider logins and encrypted consumer state), its GitHub Apps,
and its optional custom runners. Each consumer project owns its infrastructure
code, signed scope, project age identity and release workflow. Infra-workflows
owns the reusable reviewed workflow and Git state format.

## What belongs in this repository

Change this repository when an issue concerns the shared workflow, review
gates, state format or tenant configuration contract. Keep tenant-specific
credentials, live operational records and project examples with their owners.
