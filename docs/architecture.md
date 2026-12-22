# Architecture

BlackScope is one Python package with no runtime dependencies and no service.
Each command starts, reads or writes files under `~/.blackscope`, and exits.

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
| `check`, `show` and the `crypto` commands | `check`, `crypto_cli` |
| One walk for all analyzers, on several processes | `code_scan`, `workers` |
| The one result: report, summary, SARIF, findings file, fix briefs | `check_report`, `check_brief` |
| Read a directory without following links | `crypto_walk` |
| Choose the reader for a file, build the report | `crypto_registry`, `crypto_scan`, `crypto_report` |
| Names of algorithms and their classes | `crypto_catalog` |
| Follow names and values through one file, or through parts of several | `crypto_flow` |
| Choose the parts of other files that a file needs, and put the results together | `crypto_project`, `crypto_outline` |
| Readers and rules for each language | `crypto_python`, `crypto_javascript`, `crypto_go`, `crypto_java`, `crypto_settings` |
| What a reader takes and returns | `crypto_analysis` |
| Recommendations and fix briefs, by fixed rules | `crypto_recommend`, `crypto_brief` |
| The record of a code scan | `crypto_store` |
| `status`, `recover`, `retention` and `delete`, `doctor` | `status`, `recovery`, `retention`, `doctor` |
| `explain`: manual exchange, local service | `advisory`; `interpretation`, `local_chat` |
| Copy a GitHub repository for `check` | `repository` |
| Start another program with limits, and end its process group | `programs` |
| Rehearsal and its confined fictional application | `rehearsal`, `_workshop` |
| Toy states for the [benchmark](benchmark.md). No command uses it | `laboratory` |

Only `collection` contacts a public network itself, and only for `collect`. Only
`repository` starts a program that does: git, for the one GitHub address confirmed
with `--confirm-download`. Only `local_chat` connects to a local service, and only
with `--confirm-local`. `rehearsal` and `doctor` start the system OpenSSL and an
isolated Python process. There is no plugin loading, shell or bundled model.

`scripts/`, `build_support/`, `tests/` and `evaluation/` are development tools
and are not installed.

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
| Names are followed only into files that were read | `crypto_project` | `test_crypto_project`: `test_files_that_are_not_part_of_the_project_are_never_read` |
| Following several files ends, and a report says what was left out | `crypto_project` | `test_crypto_project`: `test_files_that_import_each_other_come_to_an_end`<br>`test_crypto_project`: `test_too_little_time_is_said` |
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
| `scan-receipt.json` | The hashes of those files |
| `revoked.json` | Withdrawal. Blocks everything except inspection and deletion |
| `.retired` | Deletion began. The ID cannot be used again |

A file is completed under a temporary name first. HTTPS record IDs come from the
permission reference, so one permission cannot open two records in one home.
Hashes find accidents and partial edits. They are not signatures: see the
[threat model](threat-model.md).

To add a command group, follow [the contributor notes](cli.md#for-contributors-adding-a-command-group).
