# Execution references

| Item | Location |
| --- | --- |
| Tenant config | `<state-repo>`, protected `main` branch (`config/`) |
| Git state | `<state-repo>`, orphan `state` branch (`state/`) |
| State reader | [read-state](../.github/actions/read-state/action.yml) |
| Infrastructure workflow | [infra.yml](../.github/workflows/infra.yml) |
| Review gate action | [review-gate](../components/workflow/jobs/review-gate/action.yml) |
| Default runner | `["ubuntu-24.04"]` (overridable via `inputs.runs-on`) |
| Report job | `ubuntu-24.04` |
| Bootstrap credential | `secrets.bootstrap` (`INFRA_BOOTSTRAP` JSON) |
