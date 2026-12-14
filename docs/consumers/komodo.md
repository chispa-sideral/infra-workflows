# Komodo deployment

Use a project-owned identity scoped to the stack. The consumer workflow runs
its deployment through the Komodo API after reading the infrastructure state.
Keep the identity's API key and secret in the project's own storage, such as
an [in-repo SOPS file](credentials.md#example-an-in-repo-sops-file), and pass
them to the deploy command with `sops exec-env`. See
[consumer deployments](deployment.md).
