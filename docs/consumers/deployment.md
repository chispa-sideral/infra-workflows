# Consumer deployments

Deploy from the consumer's own workflow using its own credentials. The
`release` job in [consumer setup](../../CONSUMERS.md#5-add-the-workflow) reads
the infrastructure state with `read-state` and passes nonsensitive outputs to
the deployment, for example:

```sh
tofu -chdir=infra output -state="$STATE" -raw hostname
```

The project chooses where to keep release credentials. Examples include an
[in-repo SOPS file](credentials.md#example-an-in-repo-sops-file),
a file on a host installed [by the apply](credentials.md#example-native-delivery-from-apply)
or [by a project job](credentials.md#example-ssh-delivery-to-a-host),
a GitHub secret the root writes and the project's own secret manager. A
release without an infrastructure change uses the state that `prepare` read.

Choose the backend and workflow for any separate deployment OpenTofu root in
the consumer repository, outside `infra/`. Keep the infrastructure review in
the infrastructure workflow.
