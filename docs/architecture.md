# Architecture and threat model

BlackScope is one Python package with no runtime dependencies and no service. Each command starts, reads or
writes files under `~/.blackscope`, and exits.

| Look for | Section |
| --- | --- |
| What is protected, and what is not | [Threat model](#threat-model) |
| Text and models that try to give orders | [Hostile text](#hostile-text), [optional advice](#optional-advice) |
| The one part that runs in a sandbox | [The rehearsal](#the-rehearsal) |
| The code | [What a command does](#what-a-command-does), [modules](#where-things-live), [files of a record](#what-a-record-holds) |
| Proof | [Rules and their tests](#which-rule-protects-it-and-which-test-proves-it) |

## Threat model

**Protected:** permission and its scope, private inputs, evidence, reports,
imported findings, and each person's consent.

**Trusted:** you, the origin of the permission, the operating system, Python,
OpenSSL, the clock, the installed package, your home folder and your terminal.
For HTTPS also the system resolver, routing and certificate list. The installer
also trusts the checkout it runs from.

Use a separate account without root access, on a local Linux filesystem that is
not shared, synced or under version control.

| Threat | What BlackScope does | What remains |
| --- | --- | --- |
| Use without permission, or after it ended | Checks the exact scope, kind and time window at each command, before each save and before output | It cannot check who gave permission. A check and the next write are two steps, so a withdrawal in between can come too late |
| A repeated or redirected request | Spends the attempt first. One request, no retry, no redirect | Another account, home folder or a restored backup does not know the attempt was used |
| A hostile [GitHub repository](check.md#check-a-github-repository) | git downloads objects and never checks them out. BlackScope writes ordinary files itself, without links, and limits size, count and time. Hooks, filters, redirects and other protocols are off | Flaws in git itself. The login git has is used for the address you confirm |
| Misleading DNS answers | Refuses the whole answer if any address is not public, then connects to one checked IPv4 address | A public address does not prove ownership. Interception or a hostile public server is still possible. Use your own egress controls |
| A hostile response or snapshot | Size and time limits, fixed patterns, typed yes or no facts. Text, cookie values and links are dropped | A server can send misleading headers |
| A hostile findings file | Size, depth and count limits, all or nothing. References are never opened. Listed secret formats are removed, some doubtful text is flagged, and exports escape text | [Some private data is neither removed nor flagged](findings.md#neither-removed-nor-flagged). A slow file can keep an import busy for over a minute. `revoke` works while it is read |
| A source or person who overstates a fix | Source claims never change state. Closing needs another name and new evidence | Names are typed, not authenticated. One person can use two names |
| A misleading local model | Accepts only fixed choices, prints no model text and changes no record. Only `explain` uses one, and it sends one rule name | The answer can be wrong. BlackScope cannot see what the service keeps or forwards. The socket owner check does not identify the program |
| Edited, missing or swapped files | Hashes and links between files are checked before use | Someone who can write to the account can rewrite a whole record. Hashes are not signatures |
| Other local users | Owner and mode checks, no links, refuses a shared home and Git folders | No encryption. An administrator or a program in your account can read everything |
| An interrupted command | [Confirmed recovery](cli.md#after-an-interruption) for stopped processes | Power loss and disk faults are not covered |
| Private data in Git or a package | `scripts/audit.py` refuses recognized records and secrets. Builds accept only listed files | Excerpts and changed copies can pass. CI runs after upload |
| A changed dependency or build | Pinned hashes and identical builds from one commit | Nothing is signed. A match does not show that the source is safe |

Only the [rehearsal application](#the-rehearsal) runs in a sandbox. The
command line itself does not. Run one command at a time: records are locked during
a save, not for a whole workflow.

When something is unknown, BlackScope refuses it. It does not accept part of an
input. See [Limitations](limitations.md) for what this means in practice.

## Hostile text

Everything from outside is data: scanned code, imported findings, web answers, file names and answers of a
model. None of it is run, followed as an instruction or used to choose a command. There is no plug-in, shell
or free-text interpretation.

- A snapshot may hold only known yes or no settings and [listed declarations](reviews.md#offline-with-your-own-answers).
  Any other field, prose or proposed rule makes BlackScope refuse the file.
- The HTTPS request recognizes fixed patterns and drops the rest.
- Names from scanned code are marked as data in a fix brief, and unusual ones are left out. An instruction hidden
  in a name can still reach [the assistant you paste it into](crypto-scan.md#use-a-fix-brief).
- `blackscope review ID --mock` runs the check of proposed explanations with a built-in stand-in.

The tests send malformed and hostile alternatives. That does not prove that no text can mislead a model.

## Optional advice

No model is included, and none is asked by default. `explain` can get a choice between fixed sentences from
outside. The answer is never shown as text, never changes a record or a report and is not evidence.

**By file.** `blackscope explain ID --provider exchange --rule hsts` prints
`{"rule":"hsts","observed":false,"choices":["impact","limits","remedy"]}`. That names a gap, so keep it private.
An answer such as `{"rule":"hsts","choice":"remedy","tokens":"24"}` in a private file outside Git goes in with
`--response FILE`. BlackScope connects to nothing. A wrong or missing answer gives the fixed limitations instead.

**By a local service.** Leave this off unless you have reviewed the service, its model and what it logs, may tell
it about the gap, and can keep it away from files, tools, networks and paid services. BlackScope does **not**
install, start, authenticate or confine it.

```sh
blackscope explain "$id" --provider local --rule hsts --confirm-local
```

- `--confirm-local` states that you have separate permission to send this. A `private` permission does not
  include it, and BlackScope cannot check it. Token counts in an answer are unverified and are no bill.
- The service listens at `~/.blackscope-inference/chat.sock` with the model name `local`. Folder and socket
  belong to you, with modes 0700 and 0600, and are not links. The owner of the other end must be you, which does
  not show what program it is.
- Only an existing gap that is a hardening recommendation can be sent, as
  `{"rule":"hsts","observed":false,"choices":["impact","condition","limits"]}`. No ID, address or report text.
- Permission is checked again before sending and before output. `sent` says whether the request left. Nothing
  can call it back.

The protocol is a strict part of the OpenAI format: one HTTP/1.1 POST to `/v1/chat/completions` with host
`localhost`, at most 1024 bytes, temperature zero, 64 output tokens asked for, 10 seconds, no sign-in, redirect,
second try, streaming or tool calls. The answer needs `200 OK`, JSON and a length, with at most 4096 bytes of
headers and 8192 of body. Only `Date`, `Server` and `Connection: close` may appear besides:

```json
{
  "id": "chatcmpl-fixture", "object": "chat.completion", "created": 1,
  "model": "local",
  "choices": [{"index": 0, "finish_reason": "stop",
    "message": {"role": "assistant", "content": "{\"rule\":\"hsts\",\"choice\":\"condition\"}"}}],
  "usage": {"prompt_tokens": 90, "completion_tokens": 12, "total_tokens": 102}
}
```

Other fields, double keys, sums that do not fit, more than 1024 prompt or 64 completion tokens, a missing socket
or a timeout give the fixed limitations. This cannot limit what the service really computes. The tests use a
scripted stand-in, not a model, and common model servers need an adapter.

[`findings suggest`](findings.md#decide-what-to-look-at-next) uses fixed rules only. A development version could
ask a local model. That was removed because it was not shown to help: in one test on 2026-12-22,
Qwen2.5-1.5B-Instruct put 63 of 126 comparisons of fictional findings in the labeled order, the same as chance,
against 84 for the fixed rules. It called all 30 suspected pairs a duplicate, and 15 were. It missed 7 of 12
unsupported claims and flagged 2 supported ones. The author of the rules had set the labels. This says nothing
about larger models.

## The rehearsal

`blackscope rehearse` works only on Linux with x86-64. It reviews a small fictional application, Paper Workshop, before and after its settings are
corrected. It makes a one-day permission, starts the application, sends it one real TLS request, writes the report
and does the same again. Five settings change from missing to present. **These are not five vulnerabilities**, and
no gap in the second report does not prove security. Four more could only be read the second time and are not
counted as fixes. Never copy its policy into a real application without checking what that needs.
`--approve-synthetic-outline` also simulates the four statements and saves a teaching draft. Nothing is sent.

It is a separate transport, **not a mode of `collect`**: a connected socket pair without a port, name look-up or
public certificate. Its permission does not work with `collect`, or the other way round. Looking up names, choosing
the address and public trust are not exercised by it. A separate test runs the real collector against the same
application with made-up DNS answers.

The application runs in its own Python process with an empty environment. Before the first byte, it closes its
certificate files, sets limits (128 MiB, 3 seconds of processor time, an alarm after 8 seconds, 16 open files, no
file growth) and installs a Linux seccomp filter that allows little more than reading and writing open files, memory,
clocks and exit. New sockets, opened files and new programs are denied, and it tests two of these itself. If something is
missing or fails, the rehearsal stops. Never switch the filter off. The command line itself, the interpreter and
`/usr/bin/openssl`, which makes the certificate, are **not** confined.

A failed run can leave private records. `blackscope status` marks them as rehearsals. [Recover](cli.md#after-an-interruption)
them if needed, then [delete](reviews.md#private-retention) each one when it is due.

`python -m unittest -v tests.test_workshop tests.test_rehearsal` also signs three fictional members in and checks
who may read which order. That tests this application only. It does not show that BlackScope can find such faults.

## What a command does

1. `cli` parses the arguments. Mistakes are explained without repeating them.
2. `recovery.activity` marks the command as running, so `recover` cannot act on
   a record in use. It does not stop two other commands from running together.
3. `workflow.validate` loads the stored permission and checks its seal, kind,
   time window, withdrawal and retirement.
4. The command does its work on typed facts. Text from outside is never treated
   as an instruction.
5. `workflow.revalidate` checks the permission again before each save and before
   a result is printed.
6. `errors` turns a refusal into what changed, why, and what to do next.

## Where things live

| Behavior | Module |
| --- | --- |
| Commands, help, exit codes | `cli`, `errors`, `console` |
| Permission rules, strict JSON, time | `policy` |
| Create, assess, collect, compare, report, approve, revoke | `workflow` |
| Private folders and files | `storage` |
| The one HTTPS request, and what is read from it | `collection`, `markers` |
| Control catalog and observations | `assessment` |
| Second check of every observation before use | `reviewer` |
| Report wording, advice and teaching draft | `guidance`, `reporting` |
| `findings` commands | `findings_cli` |
| Read SARIF or JSON, remove secrets | `findings_import`, `findings_redact`, `findings_words` |
| Duplicates, evidence checks, states | `findings_dedup`, `findings_checks`, `findings_state` |
| Findings history and exports | `findings_store`, `findings_export` |
| Suggestions by fixed rules, output | `findings_triage`, `findings_suggest` |
| `check`, `paste`, `again`, `show` and the `crypto` commands | `check`, `crypto_cli` |
| One walk for all analyzers, on several processes | `code_scan`, `workers` |
| The one result: report, summary, SARIF, findings file, fix briefs | `check_report`, `check_brief` |
| Compare with the last check: find lines again, sort the results, show them | `check_marks`, `check_again`, `check_compared` |
| Read a directory without following links | `crypto_walk` |
| Choose the reader for a file, build the report | `crypto_registry`, `crypto_scan`, `crypto_report` |
| Names of algorithms and their classes | `crypto_catalog` |
| Follow names and values through one file | `crypto_flow` |
| Follow them from file to file. Switched off, because it takes too long | `crypto_project`, `crypto_outline` |
| Readers and rules for each language | `crypto_python`, `crypto_javascript`, `crypto_go`, `crypto_java`, `crypto_settings` |
| What a reader takes and returns | `crypto_analysis` |
| Recommendations and fix briefs, by fixed rules | `crypto_recommend`, `crypto_brief` |
| The record of a code scan | `crypto_store` |
| `status`, `recover`, `retention` and `delete`, `doctor` | `status`, `recovery`, `retention`, `doctor` |
| `explain`: manual exchange, local service | `advisory`; `interpretation`, `local_chat` |
| Copy a GitHub repository for `check` | `repository` |
| Start another program with limits, and end its process group | `programs` |
| What Linux and macOS do in different ways | `system` |
| Rehearsal and its confined fictional application | `rehearsal`, `_workshop` |
| Toy states for the [benchmark](../evaluation/README.md#regression-benchmark). No command uses it | `laboratory` |

Only `collection` contacts a public network itself, and only for `collect`. Only
`repository` starts a program that does: git, for the one GitHub address confirmed
with `--confirm-download`. Only `local_chat` connects to a local service, and only
with `--confirm-local`. `rehearsal` and `doctor` start the system OpenSSL and an
isolated Python process. There is no plugin loading, shell or bundled model.

`scripts/`, `build_support/`, `tests/` and `evaluation/` are development tools
and are not installed.

### Adding a command group

Write a module with `register(commands)` that calls `commands.add_parser(...)`
and `set_defaults(run=function)`. `function(args)` prints its result with
`console.result`, and may return an exit code. Raise `Denied` with fixed text to
refuse, and give it a reason and a next step in `errors.REASONS`. Then add one line
to `EXTENSIONS` in `cli.py`. If the group keeps its own kind of sealed record, add a
read-only function to `status.OTHER_KINDS` and compiled patterns for its file names
to `recovery.OTHER_FILES`. Until then `status` lists such a record as another kind,
and `recover` and `--unverified` refuse it as soon as it holds one of those files.

## What a record holds

One folder per ID, mode 0700. Every file is mode 0600 and written once, except
as noted.

| File | Content |
| --- | --- |
| `authorization.json` | Permission, kind of record, opening time and a hash that seals them |
| `attempt.json` | HTTPS and rehearsal only. Written before the request, so it stays spent |
| `evidence.json`, `receipt.json` | Yes or no per control, bound to the permission; the evidence hash |
| `report.json`, `report.md` | One result in two forms. The hash of the first is the fingerprint you approve |
| `approval.json`, `education.md` | Attestations and the local draft |
| `findings-event-NNNNNN.json` | One import or decision each, linked by hash |
| `findings-head.json` | Last event, so a missing one is noticed. Replaced on each change |
| `findings.json`, `.md`, `.sarif` | Exports. Replaced by the next export |
| `check-report.json`, `.md`, `check-findings.json`, `brief*.txt` | A check of code, its findings file and fix briefs |
| `crypto-report.json`, `.md`, `crypto-findings.json`, `brief*.txt` | The same from `crypto scan`, and from `check` before 0.5 |
| `check-state.json` | What the next check needs: names of files, 16 bits for each line, what was not read, versions of the rules and advisories |
| `scan-receipt.json` | The hashes of those files |
| `revoked.json` | Withdrawal. Blocks everything except inspection and deletion |
| `.retired` | Deletion began. The ID cannot be used again |

A file is completed under a temporary name first. HTTPS record IDs come from the
permission reference, so one permission cannot open two records in one home.
Hashes find accidents and partial edits. They are not signatures: see the
[threat model](#threat-model).

## Which rule protects it, and which test proves it

Each rule below was broken on purpose, one at a time. The named test then failed.

| Rule | Enforced in | Test |
| --- | --- | --- |
| Permission has exact fields, an approved status and a time window | `policy.authorize` | `test_workflow`: `test_missing_or_invalid_authorization` |
| Only listed assets, and exclusions win | `policy.scope` | `test_workflow`: `test_scope_exclusions_and_redirects` |
| One kind of permission never works as another | `workflow.check_grant`, `policy.permit_findings` | `test_rehearsal`: `test_grants_are_disjoint`<br>`test_findings`: `test_other_permissions_do_not_allow_an_import` |
| Withdrawal or expiry stops the next save and withholds output | `workflow.revalidate` | `test_workflow`: `test_withdrawal_between_report_writes_or_before_fingerprint` |
| An unfinished withdrawal blocks use too | `workflow._require_permitted` | `test_combined`: `test_unfinished_withdrawal_blocks_every_findings_command` |
| The HTTPS attempt is spent before the request | `workflow._capture` | `test_recovery`: `test_collect_never_repeats_the_request` |
| Every DNS answer must be public | `collection.resolve` | `test_collection`: `test_denied_endpoints_and_mixed_answers` |
| The connected address is the one that was checked | `collection` | `test_collection`: `test_another_connected_address_gets_no_request` |
| No redirects | `collection.headers` | `test_collection`: `test_unsafe_redirect_no_retry` |
| After a stop signal, no request, step or new save starts | `stopping.check` | `test_stopping`: `test_a_permitted_request_is_never_opened_or_continued`<br>`test_stopping`: `test_a_findings_import_is_whole_or_absent_and_says_which` |
| A GitHub address is confirmed first, and no setting sends it elsewhere | `repository.fetch` | `test_repository`: `test_nothing_is_contacted_without_the_same_address_twice`<br>`test_repository`: `test_settings_of_the_user_cannot_run_or_redirect` |
| Nothing in a downloaded repository runs or leaves its folder | `repository` | `test_repository`: `test_nothing_in_the_repository_acts_or_leaves_the_folder` |
| A stop ends other programs and what they started in their process group, also if BlackScope is killed | `programs.started` | `test_repository`: `test_a_stop_ends_git_and_everything_it_started`<br>`test_killed`: `test_git_ends_with_blackscope` |
| `status` names a leftover temporary folder, and never one in use | `recovery.leftovers` | `test_killed`: `test_only_unused_folders_of_this_account_are_named` |
| Evidence matches its receipt and permission | `workflow._checked_result` | `test_workflow`: `test_missing_changed_or_swapped_evidence` |
| Observations come only from recorded gaps and fixed wording | `reviewer.check_findings` | `test_review`: `test_independent_proposal_checks` |
| Approval needs all four attestations and the current fingerprint | `workflow.approve` | `test_workflow`: `test_approval_requires_each_flag_and_current_report` |
| A `private` permission never allows a teaching draft | `workflow.reviewed_report` | `test_workflow`: `test_private_only_forbids_even_explicit_approval` |
| Local advice needs consent, and its answer is only a choice from a list | `interpretation.interpret` | `test_local_chat`: `test_no_connection_without_consent_and_eligible_review`<br>`test_local_chat`: `test_untrusted_answers_do_not_dispatch_or_change_state` |
| Input files are yours and mode 0600. Records stay outside Git | `storage` | `test_workflow`: `test_operator_snapshot_requires_private_owner_and_mode`<br>`test_workflow`: `test_git_and_symlink_storage_denied` |
| Recovery does only what was shown | `recovery.recover` | `test_recovery`: `test_plan_is_bound_to_the_record_and_waits_for_other_commands` |
| Deletion matches the inspected inventory | `retention.delete` | `test_retention`: `test_confirmation_binds_one_current_inventory` |
| `--unverified` covers only your own recognized files | `retention.unverified` | `test_cli`: `test_unverified_never_covers_the_wrong_record_or_unsafe_files` |
| No file that names another record is deleted or replaced | `recovery.names_record` | `test_cli`: `test_unverified_refuses_when_any_file_names_another_record`<br>`test_recovery`: `test_recovery_never_removes_evidence_of_another_record`<br>`test_ownership`: `test_interrupted_deletion_finishes_only_under_its_own_id`<br>`test_ownership`: `test_export_of_another_record_is_never_deleted_or_replaced`<br>`test_ownership`: `test_review_file_under_another_name_is_never_deleted_or_replaced` |
| Imported text is redacted before it is stored | `findings_redact` | `test_findings`: `test_no_supported_class_survives_in_any_field`<br>`test_findings_redaction`: `test_every_listed_format_is_removed` |
| Text that may still hold a secret is pointed out and never called clean | `findings_redact.possible_secret` | `test_findings_redaction`: `test_flag_is_shown_everywhere_and_changes_no_state` |
| Only the documented state changes are possible | `findings_state.TRANSITIONS` | `test_findings`: `test_every_transition_and_every_refusal` |
| Closing needs another name and new evidence | `findings_state` | `test_findings`: `test_example_from_import_to_independent_closure` |
| Values that redaction made equal are never merged | `findings_dedup` | `test_findings_matching`: `test_redacted_matches_are_at_most_suspected` |
| Items that one file lists apart, with nothing in it linking them, are not suspected later | `findings_dedup` | `test_findings_correctness`: `test_items_kept_apart_stay_apart_for_every_reason` |
| An edited, missing or shortened findings history blocks use | `findings_store._events` | `test_findings`: `test_changed_removed_or_reordered_history_blocks_use`<br>`test_findings_correctness`: `test_a_shortened_history_is_refused` |
| Imported text cannot format an export | `findings_export.escape` | `test_findings`: `test_hostile_text_is_inert` |
| Scanned code is read, never run, and links in it are not followed | `crypto_walk` | `test_crypto_check`: `test_links_and_special_files_are_not_opened` |
| Every file is examined, partly examined or skipped with a reason | `crypto_walk` | `test_crypto_check`: `test_every_file_is_counted_once` |
| One file cannot hold up the scan | `crypto_registry.analyze` | `test_crypto_limits`: `test_a_file_that_takes_too_long_is_skipped_and_the_rest_is_not`<br>`test_crypto_limits`: `test_a_file_that_takes_too_much_memory_is_skipped` |
| A process that dies or fails loses one file or one part, and the report says so | `workers.Crew`, `code_scan` | `test_check`: `test_a_process_that_dies_loses_one_file`<br>`test_check`: `test_a_judgement_that_dies_takes_no_other_with_it` |
| The number of processes does not change the result | `code_scan` | `test_check`: `test_the_number_of_processes_changes_nothing` |
| No reading process outlives BlackScope | `workers` | `test_check`: `test_every_process_ends_with_blackscope` |
| What another process sends back is data only | `workers.plain` | `test_check`: `test_only_plain_data_comes_back` |
| File names cannot format a report or act on a terminal | `crypto_walk.shown` | `test_crypto_check`: `test_names_cannot_act_on_a_terminal_or_in_markdown` |
| A changed code scan is not shown or deleted without notice | `crypto_store.verify` | `test_crypto_check`: `test_a_changed_file_is_noticed` |
| Suggestions use no model or network and change nothing | `findings_suggest` | `test_findings_suggest`: `test_works_without_a_model_and_opens_no_socket` |
| Refusals and faults do not repeat input | `cli`, `errors` | `test_cli`: `test_bad_arguments_are_explained_without_repeating_them`<br>`test_cli`: `test_faults_hide_details_and_use_their_own_exit_code` |

[CONTRIBUTING.md](../CONTRIBUTING.md#check-a-change) says how to run the tests.
Known gaps are in [Limitations](limitations.md#what-the-tests-do-not-show).
