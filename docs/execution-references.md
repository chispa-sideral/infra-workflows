# Execution references

| Item | Location |
| --- | --- |
| Tenant config | `<state-repo>`, protected `main` branch (`config/`) |
| Git state | `<state-repo>`, orphan `state` branch (`state/`) |
| State reader | [read-state](../.github/actions/read-state/action.yml) |
| Token for another repository | [github-token](../.github/actions/github-token/action.yml); its grants are in the target's signed `infra/scope.md` |
| Infrastructure workflow | [infra.yml](../.github/workflows/infra.yml) |
| Review gate action | [review-gate](../components/workflow/jobs/review-gate/action.yml) |
| Default runner | `["ubuntu-24.04"]` (overridable via `inputs.runs-on`) |
| Report job | The same runner selector as the other jobs (`inputs.runs-on`) |
| Broker location | `inputs.broker` (the operator's `INFRA_BROKER` variable); its digest is pinned per workflow ref in [broker_client.py](../components/workflow/infra_workflow/broker_client.py) and, for `github-token`, in [lib.mjs](../.github/actions/github-token/lib.mjs) |
| Broker service | [components/broker](../components/broker/infra_broker/service.py), described in [token broker](broker.md) |
| Broker image | `ghcr.io/chispa-sideral/infra-workflows-broker`, published by [broker-image.yml](../.github/workflows/broker-image.yml) on `broker-v*` tags |
| Client and broker wire contract | [tests/contract](../tests/contract/test_broker_wire.py) |
| Tenant key registry | `<state-repo>`, protected `main` branch (`config/keys.json`) |
