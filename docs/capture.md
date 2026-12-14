# Capture, triage and retrieve

GitHub Issues in `chispa-sideral/infra-workflows` is the only work tracker. Always pass
`--repo chispa-sideral/infra-workflows`. Knowledge belongs in [the docs home](README.md);
work belongs in issues.

## Decide whether to accept a handoff

Before taking on a handoff, determine which project owns the work. Apply
[the ownership boundary](intent.md#what-a-consumer-request-changes-here) to
consumer requests. Decline a handoff for work owned entirely by another
project, even if the sender names an infra-workflows issue. For a mixed
handoff, accept only the part infra-workflows owns.

Route explicitly requested contributions to another project through the
[other-projects procedure](#deferred-observations-and-other-projects).

## Decide whether to write

Create or update an issue for a substantive request, an open decision, an
actionable follow-up or a blocker that needs later pickup, or when the owner asks.
Work finished in the conversation or an existing PR needs no issue. A handback,
merge or passed check alone warrants no write. Intake records the request; it
does not start delivery.

When recording a handoff, include the platform-owned request, decision, or
qualification evidence. Link to the consumer's record for its configuration and
host setup.

## Search, then create or update

```sh
gh issue list --repo chispa-sideral/infra-workflows --state all --search '<terms>'
gh issue view NUMBER --repo chispa-sideral/infra-workflows --json number,title,body,state,comments,url
```

Reuse existing coverage. Update its body when the outcome, acceptance, needed
decision, blocker or next action changes. Otherwise create the smallest useful
issue:

```sh
gh issue create --repo chispa-sideral/infra-workflows --title '<title>' --body-file <file>
gh issue edit NUMBER --repo chispa-sideral/infra-workflows --body-file <file>
```

Keep the body current and short: the request, desired outcome, acceptance, open
decisions and links. Do not invent priority or dates. No labels or templates are
required. Add a comment only for discussion that needs attention, not progress
narration. Use `mafe-si:reporting-for-humans` for the text and `mafe-si:pre-post`
before each tracker write.

## Dependencies

For a real prerequisite, add a native blocked-by link:

```sh
gh issue edit CONSUMER_URL --repo chispa-sideral/infra-workflows --add-blocked-by PREREQUISITE_URL
gh issue edit CONSUMER_URL --repo chispa-sideral/infra-workflows --remove-blocked-by PREREQUISITE_URL
```

Related work and preferred ordering are ordinary links, not blockers.

## Completion

Use closing keywords in a PR only for issues it fully resolves; reference the
others. Closing keywords act on merge into `main`. Close a fully resolved issue
that stays open with `gh issue close NUMBER --repo chispa-sideral/infra-workflows`.

## Deferred observations and other projects

Record an off-task finding briefly with the same search-then-write steps, then
resume. Work owned by another project goes through `mafe-si:coordinate-projects`
to that project's own session; do not write into its records from here.
