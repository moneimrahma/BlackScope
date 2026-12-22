"""Problems that can only appear between imported findings and the other records."""

import json
import os
import sys
from pathlib import Path

from blackscope import (
    cli,
    findings_cli,
    findings_store,
    findings_suggest,
    policy,
    recovery,
    status,
    workflow,
)
from tests.test_findings import EXAMPLES, Findings
from tests.test_findings_matching import native
from tests.test_recovery import FLAGS, ID, Store

ROOT = Path(__file__).resolve().parents[1]
REVIEW_ONLY = (
    ("assess",),
    ("collect", "--confirm-https"),
    ("review",),
    ("report",),
    ("explain", "--provider", "exchange", "--rule", "hsts"),
    ("approve", "--rule", "hsts", "--report-sha256", "0" * 64, *FLAGS),
)


def findings_commands(key, item, path):
    """One call of every findings command that takes a record."""
    person = ("--by", "Ann Lee", "--reason", "Checked")
    options = {
        "import": (path,),
        "show": (item,),
        "duplicate": (item, "--of", item, *person),
        "distinct": (item, item, *person),
        "confirm": (item, *person, "--evidence", "a"),
        "close": (item, *person, "--evidence", "a"),
    }
    for task in findings_suggest.TASKS:
        yield "findings", "suggest", key, task
        yield (
            *("findings", "suggest", key, task),
            *("--provider", "local", "--include-text"),
        )
    for name in findings_cli.COMMANDS:
        if name not in ("init", "suggest"):
            extra = (item, *person) if name in findings_cli.ACTIONS else ()
            yield "findings", name, key, *options.get(name, extra)


class Combined(Findings):
    def refused(self, *args):
        code, out, err = self.raw(*args)
        self.assertEqual((code, out), (2, ""), err)
        self.assertIn("\n  Why:  ", err)
        self.assertIn("\n  Next: ", err)
        return err

    def view(self, key=None):
        code, out, err = self.raw("status", key or self.key, "--json")
        self.assertEqual((code, err), (0, ""))
        return json.loads(out)["records"][0]

    def delete(self, key, *flags):
        code, out, err = self.raw("retention", key, *flags)
        self.assertEqual(code, 0, err)
        digest = json.loads(out)["inventory_sha256"]
        args = ("--confirm-delete", key, "--inventory-sha256", digest, *flags)
        self.assertEqual(self.raw("delete", key, *args)[0], 0)
        self.assertEqual(self.view(key)["condition"], "retired")

    def test_review_commands_refuse_a_findings_record(self):
        self.start(native({}))
        before = self.bytes()
        demo = self.raw("init", "--demo")[1].strip()
        self.assertEqual(self.raw("assess", demo)[0], 0)
        calls = [(name, self.key, *rest) for name, *rest in REVIEW_ONLY]
        calls += [("compare", demo, self.key), ("compare", self.key, demo)]
        for args in calls:
            with self.subTest(command=args[0]):
                err = self.refused(*args)
                self.assertIn("does not apply to imported findings", err)
                self.assertIn(f"Next: blackscope findings status {self.key}", err)
        self.assertIn("findings", self.raw("validate", self.key)[1])
        self.assertEqual(self.bytes(), before)

    def test_findings_commands_refuse_every_other_record(self):
        grant = workflow.demo(policy.now())
        live = {
            "activities": ["public-https-metadata"],
            "resource": "https://demo.example/",
        }
        lab = workflow.lab_grant(policy.now(), "lab-" + "0" * 32)
        path = self.private(native({}))
        for source, record in (
            ("synthetic", grant),
            ("operator", grant),
            ("https", grant | live),
            ("lab", lab),
        ):
            key = workflow.begin(record, source, policy.now())
            for args in findings_commands(key, "F-" + "0" * 16, path):
                with self.subTest(source=source, command=args[1]):
                    err = self.refused(*args)
                    self.assertIn("does not permit holding", err)
            self.assertEqual(
                os.listdir(self.home / ".blackscope" / key), ["authorization.json"]
            )

    def test_permission_files_name_the_right_command(self):
        review = json.loads(
            (ROOT / "examples/synthetic_demo/authorization.json").read_text()
        )
        held = self.private(self.grant, "held.json")
        self.assertIn(
            "Next: blackscope findings init",
            self.refused("init", "--authorization", held),
        )
        for value, words in (
            (review, "not for imported findings"),
            (json.loads((EXAMPLES / "review.json").read_text()), "a findings file"),
            ({}, "Missing fields: activities"),
            (self.grant | {"owner": " "}, "Check this field: owner"),
            (self.grant | {"assets": []}, "1 field(s)"),
        ):
            path = self.private(value, "other.json")
            err = self.refused("findings", "init", "--authorization", path)
            self.assertIn(words, err)
            self.assertIn("No record was created.", err)

    def test_status_describes_every_stage_and_names_a_working_command(self):
        def follow(title, words):
            view = self.view()
            self.assertEqual(status.headline(view)[0], title)
            command = view["next"][0]["command"]
            self.assertIn(words, command)
            if "FILE" not in command:
                self.assertEqual(self.raw(*command.split()[1:])[0], 0)

        self.start()
        follow("waiting for findings", "findings import")
        (item,) = self.ok("import", self.key, self.private(native({})))["items"]
        follow("1 open finding", "external-report")
        self.act("confirm", item, evidence=["a"])
        follow("1 open finding", "confirmed")
        self.act("claim-fixed", item)
        follow("1 open finding", "remediation-claimed")
        self.act("close", item, by="Cy Fox", evidence=["b"])
        follow("no open findings", "findings export")
        text = self.raw("status")[1]
        self.assertIn("imported findings, opened", text)
        for private in ("Workshop", "Members", "Ann Lee", item):
            self.assertNotIn(private, text)
        self.raw("revoke", self.key)
        follow("DELETE DUE", "blackscope retention")
        self.delete(self.key)

    def test_unfinished_withdrawal_blocks_every_findings_command(self):
        (item,) = self.start(native({}))
        self.raw("revoke", self.key)
        (self.folder / "revoked.json").rename(self.folder / "tmpabcd1234")
        before = self.bytes()
        for args in findings_commands(self.key, item, self.home / "input.json"):
            with self.subTest(command=args[1]):
                self.assertIn("not finished", self.refused(*args))
        self.assertEqual(self.bytes(), before)
        view = self.view()
        self.assertEqual(view["condition"], "interrupted")
        code = self.raw("recover", self.key)[1].rpartition("--confirm ")[2].strip()
        self.assertEqual(self.raw("recover", self.key, "--confirm", code)[0], 0)
        self.assertEqual(self.view()["permission"]["state"], "withdrawn")
        self.delete(self.key)

    def test_a_record_larger_than_other_files_can_be_deleted_when_damaged(self):
        text = {"description": "Long text. " * 1500}
        self.start(native(*(text | {"source_id": f"EX-{n}"} for n in range(9))))
        event = self.folder / "findings-event-000001.json"
        self.assertGreater(event.stat().st_size, 65536)
        event.write_bytes(event.read_bytes().replace(b"Long", b"Lost", 1))
        self.assertEqual(self.view()["condition"], "damaged")
        self.assertIn(
            "--unverified",
            self.refused("findings", "list", self.key)
            + self.refused("retention", self.key),
        )
        self.delete(self.key, "--unverified")

    def test_each_findings_file_can_say_which_record_it_is(self):
        fields = ("assessment_id", "record_id", "blackscope/recordId")
        title = " ".join(f'"{name}": "{"b" * 32}"' for name in fields)
        self.start(native({"title": title}))
        self.ok("export", self.key)
        (self.folder / "authorization.json").write_text("{")
        view = json.loads(self.raw("retention", self.key, "--unverified")[1])
        found = [name for name in view["files"] if name.startswith("findings")]
        self.assertEqual(view["named_by"], found)
        self.assertEqual(len(found), 5)
        for name in found:
            with self.subTest(name=name):
                path = self.folder / name
                data = path.read_bytes()
                path.write_bytes(data.replace(self.key.encode(), b"c" * 32))
                err = self.refused("retention", self.key, "--unverified")
                self.assertIn("names another record", err)
                path.write_bytes(data)

    def test_a_confirmation_that_cannot_be_taken_back_says_so(self):
        (item,) = self.start(native({}))
        self.act("confirm", item, evidence=["a"])
        before = self.bytes()
        for action in ("reject", "reopen", "needs-evidence", "confirm"):
            with self.subTest(action=action):
                extra = ("--evidence", "b") if action == "confirm" else ()
                err = self.refused(
                    *("findings", action, self.key, item),
                    *("--by", "Ann", "--reason", "Wrong item", *extra),
                )
                self.assertIn("cannot take a confirmation back", err)
                self.assertIn("say so to whoever reads the export", err)
        self.assertEqual(self.bytes(), before)

    def test_unknown_and_swapped_ids_are_explained(self):
        (item,) = self.start(native({}))
        self.assertIn("No such record", self.refused("findings", "list", "a" * 32))
        swapped = self.refused("findings", "show", item, self.key)
        self.assertIn("record ID comes first", swapped)
        self.assertIn(
            f"findings list {self.key}",
            self.refused("findings", "show", self.key, "F-" + "0" * 16),
        )

    def test_lost_output_uses_the_same_exit_code(self):
        self.start(native({}))
        for args in (
            ("status", self.key),
            ("list", self.key, "--json"),
            ("export", self.key, "--format", "json", "--stdout"),
            ("export", self.key),
        ):
            with open("/dev/full", "w") as full:
                pid = os.fork()
                if pid == 0:
                    os.dup2(full.fileno(), 1)
                    with open(os.devnull, "w") as quiet:
                        sys.stdout = open(1, "w", closefd=False)
                        sys.stderr = quiet
                        os._exit(cli.main(["findings", *args]))
                self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 3)

    def test_names_do_not_clash(self):
        self.assertNotIn("findings", cli.COMMANDS)
        names = [
            findings_store.HEAD,
            findings_store.PARTIAL,
            "findings-event-000001.json",
        ]
        for name in (*names, *findings_store.EXPORTS.values()):
            self.assertNotIn(name, recovery.FILES)
            self.assertIsNone(recovery.TEMPORARY.fullmatch(name))
            self.assertTrue(recovery.recognized(name))


class KilledFindings(Store):
    """SIGKILL before every write, sync, rename and result of findings commands."""

    def opened(self):
        return self.call("findings", "init", "--authorization", self.permission())

    def permission(self):
        path = self.root.parent / "permission.json"
        path.write_bytes((EXAMPLES / "permission.json").read_bytes())
        path.chmod(0o600)
        return path

    def report(self, *changes):
        path = self.root.parent / "input.json"
        path.write_text(json.dumps(native(*changes)))
        path.chmod(0o600)
        return path

    def items(self, key):
        return json.loads(self.call("findings", "list", key, "--json"))["items"]

    def imported(self):
        key = self.opened()
        self.call("findings", "import", key, self.report({}, {"source_id": "EX-2"}))
        return key

    def confirmed(self):
        key = self.imported()
        items = [item["id"] for item in self.items(key)]
        self.call(
            *("findings", "confirm", key, *items),
            *("--by", "Ann", "--reason", "x", "--evidence", "a"),
        )
        return key

    def test_findings_init(self):
        for stop in range(1, 40):
            self.fresh()
            if not self.kill(
                stop, "findings", "init", "--authorization", self.permission()
            ):
                break
            for key in self.keys():
                if self.settle(key):
                    self.call("findings", "status", key)
        self.assertGreater(stop, 5)

    def test_findings_import(self):
        for stop in range(1, 40):
            self.fresh()
            key = self.imported()
            path = self.report({"source_id": "EX-3"}, {"source_id": "EX-4"})
            if not self.kill(stop, "findings", "import", key, path):
                break
            with self.subTest(stop=stop):
                self.settle(key)
                self.assertIn(len(self.items(key)), (2, 4))
                self.call("findings", "import", key, path)
                self.assertEqual(len(self.items(key)), 4)
        self.assertGreater(stop, 5)

    def test_findings_action_and_export(self):
        for stop in range(1, 40):
            self.fresh()
            key = self.confirmed()
            items = [item["id"] for item in self.items(key)]
            command = ("findings", "claim-fixed", key, *items)
            if not self.kill(stop, *command, "--by", "Bo", "--reason", "x"):
                break
            with self.subTest(stop=stop):
                self.settle(key)
                (state,) = {item["state"] for item in self.items(key)}
                self.assertIn(state, ("confirmed", "remediation-claimed"))
        self.assertGreater(stop, 5)
        for key in self.each_kill(self.confirmed, "findings", "export", ID):
            self.settle(key)
            for name, data in self.files(key).items():
                if name in ("findings.json", "findings.sarif"):
                    json.loads(data)
            self.call("findings", "export", key)

    def test_findings_revoke_and_delete(self):
        for key in self.each_kill(self.confirmed, "revoke", ID):
            complete = any(b'"revoked"' in data for data in self.files(key).values())
            if complete:
                self.call("findings", "list", key, code=2)
            view = self.settle(key)
            self.assertEqual(view["permission"]["state"] == "withdrawn", complete)
        for stop in range(1, 40):
            self.fresh()
            key = self.confirmed()
            self.call("findings", "export", key)
            digest = json.loads(self.call("retention", key))["inventory_sha256"]
            command = ("delete", key, "--confirm-delete", key, "--inventory-sha256")
            if not self.kill(stop, *command, digest):
                break
            started = ".retired" in self.files(key)
            view = self.settle(key)
            self.assertEqual(view["condition"], "retired" if started else "normal")
            self.call("findings", "list", key, code=2 if started else 0)
        self.assertGreater(stop, 5)
