"""What each kind of result in settings files means, and how to change it."""

from dataclasses import dataclass

from .weakness import CHECK, HIGH, LOW, MEDIUM

DAY = "2026-12-22"
DOCKER_USER = (
    "Dockerfile reference, USER",
    "https://docs.docker.com/reference/dockerfile/#user",
    DAY,
)
DOCKER_SECRETS = (
    "Docker build secrets",
    "https://docs.docker.com/build/building/secrets/",
    DAY,
)
DOCKER_PORTS = (
    "Docker port publishing",
    "https://docs.docker.com/engine/network/port-publishing/",
    DAY,
)
DOCKER_SAFE = (
    "Docker Engine security",
    "https://docs.docker.com/engine/security/",
    DAY,
)
GITHUB = (
    "GitHub Actions, secure use reference",
    "https://docs.github.com/en/actions/reference/security/secure-use",
    DAY,
)
GITHUB_LAB = (
    "GitHub Security Lab, untrusted input",
    "https://securitylab.github.com/resources/github-actions-untrusted-input/",
    DAY,
)
SUPABASE = (
    "Supabase, Row Level Security",
    "https://supabase.com/docs/guides/database/postgres/row-level-security",
    DAY,
)
SUPABASE_API = (
    "Supabase, securing your API",
    "https://supabase.com/docs/guides/api/securing-your-api",
    DAY,
)
SUPABASE_LINT = (
    "Supabase, advisors",
    "https://supabase.com/docs/guides/observability/advisors",
    DAY,
)
FIREBASE = (
    "Firebase, avoid insecure rules",
    "https://firebase.google.com/docs/rules/insecure-rules",
    DAY,
)
NEXT = (
    "Next.js, headers",
    "https://nextjs.org/docs/app/api-reference/config/next-config-js/headers",
    DAY,
)

PLACES = {
    "used-here": "The secret is used here while the image is built.",
    "fetched-here": "The code of a stranger is fetched here.",
    "passed-here": "The text is passed on here.",
}
REASONS = {
    "hardening": "This alone gives nobody access. It makes another mistake worse.",
    "second-mistake": "A stranger first needs a way into the container.",
    "page-breaks-out": "A page first has to break the browser, and nothing else holds it then.",
    "development-file": "The name of the file says that it is for development.",
    "wrong-answer": "Someone between the two computers can send a wrong answer.",
    "shows-internals": "Error pages show code and settings to visitors.",
    "image-readers": "Everyone who can get the image can read it.",
    "code-readers": "Everyone who can read the code can read it.",
    "page-readers": "Everyone who opens the page could read it.",
    "opens-to-anyone": "Anyone who reaches the port gets in without a password or with one that is tried first.",
    "one-lock": "Only the password of the database protects it from everyone who reaches the port.",
    "write-rights": "The job has write rights, and anyone with a GitHub account can start it.",
    "secrets": "The job uses secrets, and what it runs can come from someone else.",
    "default-rights": "Anyone with a GitHub account can start it, and the file does not limit the rights of its token.",
    "read-only": "Anyone can start it, but the job has read rights only and uses no secret.",
    "copy-only": "From a copy of the project it runs without secrets and with read rights only.",
    "own-machine": "It runs on a machine of your own, which can keep changes after the job.",
    "after-merge": "The text comes from a commit, so someone has to accept it first.",
    "approval": "The job uses an environment, which can ask a person before it starts.",
    "asked-first": "A label, a named account or an earlier step may keep strangers out.",
    "public-key": "The public key of the app is enough. It is in every visitor's browser.",
    "any-account": "It takes an account, and anyone may be able to make one.",
    "account-takeover": "Users can change this about themselves and get other rights.",
    "maybe-public": "Data that is public on purpose may be read by everyone.",
    "public-files": "Everyone with the address of a file can read it, without an account.",
    "no-account": "It works without an account.",
    "until-a-day": "Everyone has access until the day in the rule.",
    "visitor-session": "A stranger needs a signed-in visitor to open another page.",
    "browsers-refuse": "Browsers refuse this pair, so it does not work and invites a worse fix.",
}


# What a reason says in the words that all detectors share.
FACTS = {
    "development-file": ("development-only",),
    "read-only": ("read-only",),
    "copy-only": ("read-only",),
    "any-account": ("needs-sign-in",),
}


@dataclass(slots=True, frozen=True)
class Fix:
    """What to change. sources: (title, address, day it was checked)."""

    problem: str
    harm: str
    change: str
    also: tuple = ()
    test: str = ""
    sources: tuple = ()


@dataclass(slots=True, frozen=True)
class Kind:
    rule: str
    cwe: int
    what: str
    question: str
    fix: Fix


def _kind(rule, cwe, what, question, harm, change, test, *sources, also=()):
    return Kind(rule, cwe, what, question, Fix(what, harm, change, also, test, sources))


LIVE = "Is this file used for anything that strangers can reach?"
ON_PURPOSE = "Does this service need it, and does nothing else share the machine?"

KINDS = {
    "runs-as-root": _kind(
        "unsafe-container",
        250,
        "The program in the container runs as root.",
        "Does the base image or the start script change to another user?",
        "After a break-in through the app, root makes it easier to reach the machine around the container.",
        "Add a USER line with an account other than root after the last step that needs root. The node image has the user node. In Compose use user, in Kubernetes runAsNonRoot and runAsUser.",
        "Run id in the container. It must not say uid=0.",
        DOCKER_USER,
        also=("Give that user only the folders that the app writes to.",),
    ),
    "secret-in-image": _kind(
        "unsafe-container",
        538,
        "A password, key or token is written into the image.",
        "Is the value a real one?",
        "Whoever gets the image can use the secret.",
        "Remove the value and give it to the container when it starts. For the build use RUN --mount=type=secret.",
        "docker history --no-trunc and docker inspect must not show the value.",
        DOCKER_SECRETS,
        also=(
            "Replace the secret with a new one. Old images and the Git history still have it.",
        ),
    ),
    "build-argument-secret": _kind(
        "unsafe-container",
        538,
        "A secret is given to the build as an argument and stays in the history of the image.",
        "Is the value a real secret?",
        "Whoever gets the image can read the secret from its history.",
        "Use docker build --secret and RUN --mount=type=secret in place of ARG.",
        "docker history --no-trunc must not show the value.",
        DOCKER_SECRETS,
        also=("Replace the secret if an image with it was given to anyone.",),
    ),
    "browser-sandbox-off": _kind(
        "unsafe-container",
        250,
        "A browser is started without its sandbox.",
        "Does the browser open pages that others choose, and does the container run as root?",
        "A harmful page that breaks the browser can then run commands in the container.",
        "Start the browser as a user other than root and leave out --no-sandbox. If the sandbox cannot start, use the seccomp profile that the browser image documents.",
        "The page chrome://sandbox must say that the sandbox is on.",
        ("Playwright, Docker", "https://playwright.dev/docs/docker", DAY),
    ),
    "privileged-container": _kind(
        "unsafe-container",
        250,
        "The container is privileged.",
        ON_PURPOSE,
        "Whoever breaks into this container controls the whole machine.",
        "Remove privileged. Add only the single capability or device that is needed.",
        "docker inspect must show Privileged as false.",
        DOCKER_SAFE,
    ),
    "powerful-capability": _kind(
        "unsafe-container",
        250,
        "The container gets a capability that is close to full control of the machine.",
        ON_PURPOSE,
        "Whoever breaks into this container can get to the machine around it.",
        "Remove the capability, or drop all and add only what the program needs.",
        "The program must still work without it.",
        DOCKER_SAFE,
    ),
    "container-guard-off": _kind(
        "unsafe-container",
        250,
        "A protection of the container, seccomp or AppArmor, is switched off.",
        ON_PURPOSE,
        "A break-in reaches parts of the system that are normally closed.",
        "Remove the line, or use a profile that allows only the calls that are missing.",
        "The program must still work without it.",
        DOCKER_SAFE,
    ),
    "host-namespace": _kind(
        "unsafe-container",
        250,
        "The container shares the network, processes or memory of the machine.",
        ON_PURPOSE,
        "A break-in reaches services of the machine that listen only for itself.",
        "Remove the setting and publish the ports that are needed.",
        "The service must still be reachable through its port.",
        DOCKER_SAFE,
    ),
    "container-control-socket": _kind(
        "unsafe-container",
        250,
        "The container can control all containers of the machine through a mounted socket. Read-only does not prevent it.",
        ON_PURPOSE,
        "Whoever breaks into this container controls the whole machine.",
        "Remove the mount. If a tool has to list containers, put a proxy in between that allows only that.",
        "The socket must not exist inside the container.",
        DOCKER_SAFE,
    ),
    "host-folder-mounted": _kind(
        "unsafe-container",
        250,
        "The container gets a system folder of the machine.",
        ON_PURPOSE,
        "A break-in can read or change files of the machine itself.",
        "Mount only the folder that is needed, and add :ro if it is only read.",
        "The program must still work with the smaller mount.",
        DOCKER_SAFE,
    ),
    "database-port-open": _kind(
        "unsafe-container",
        250,
        "The port of a database is open on every address of the machine.",
        LIVE,
        "On a server a stranger can reach the database directly. Docker opens the port even if ufw blocks it.",
        "Remove ports. Services of the same file reach the database by its name. For your own computer use 127.0.0.1:5432:5432, in Kubernetes type ClusterIP.",
        "From another computer a connection to the port must fail.",
        DOCKER_PORTS,
        also=("Set a long password that is not in the file.",),
    ),
    "open-database-without-password": _kind(
        "unsafe-container",
        250,
        "The port of a database is open on every address of the machine.",
        LIVE,
        "On a server a stranger can reach the database directly. Docker opens the port even if ufw blocks it.",
        "Remove ports. Services of the same file reach the database by its name. For your own computer use 127.0.0.1:5432:5432, in Kubernetes type ClusterIP.",
        "From another computer a connection to the port must fail.",
        DOCKER_PORTS,
        also=("Set a long password that is not in the file.",),
    ),
    "secret-in-settings": _kind(
        "secret-in-code",
        798,
        "A password, key or token is written in a settings file.",
        "Is the value a real one?",
        "Whoever can read the code can use it.",
        "Move the value out: secrets of GitHub in a workflow, an untracked .env file or secrets in Compose, a Secret in Kubernetes.",
        "The file must only name the secret.",
        GITHUB,
        also=("Replace the secret with a new one. The Git history still has it.",),
    ),
    "certificate-check-off": _kind(
        "unsafe-transport",
        295,
        "The check of the other side's certificate is switched off.",
        "Does this connection leave the machine?",
        "Someone between the two computers can read the connection or send something else.",
        "Remove the option. For a certificate of your own, install its authority, for example with NODE_EXTRA_CA_CERTS or curl --cacert.",
        "The same command must work without the option.",
        (
            "Node.js, command line",
            "https://nodejs.org/api/cli.html#node_tls_reject_unauthorizedvalue",
            DAY,
        ),
    ),
    "script-over-http": _kind(
        "unsafe-transport",
        319,
        "A script comes over plain http and is run at once.",
        "Can the address be reached with https?",
        "Someone between the two computers can send other commands.",
        "Use https, save the file and compare its SHA-256 before it runs.",
        "The build must stop if the file changes.",
        ("curl, --proto", "https://curl.se/docs/manpage.html#--proto", DAY),
    ),
    "debug-variable": _kind(
        "debug-in-production",
        489,
        "A variable switches debug mode on.",
        LIVE,
        "Error pages show code, settings and sometimes a console to visitors.",
        "Remove the variable or set it to 0. Set it only on your own computer.",
        "A page with an error must show no code.",
        (
            "Flask, debugging",
            "https://flask.palletsprojects.com/en/stable/debugging/",
            DAY,
        ),
    ),
    "debug-server": _kind(
        "debug-in-production",
        489,
        "The start command runs a server that is made for development.",
        LIVE,
        "Error pages show code and settings to visitors.",
        "Start the production server: next build and next start, or gunicorn for Flask and Django.",
        "A page with an error must show no code.",
        (
            "Django, deployment checklist",
            "https://docs.djangoproject.com/en/5.2/howto/deployment/checklist/",
            DAY,
        ),
        (
            "Flask, debugging",
            "https://flask.palletsprojects.com/en/stable/debugging/",
            DAY,
        ),
    ),
    "workflow-injection": _kind(
        "unsafe-workflow",
        94,
        "Text that someone else writes, such as a title or a branch name, becomes part of a command.",
        "Can someone without rights in this project start this job?",
        "A stranger can run commands in the job and use its token and secrets.",
        'Put the text into env and use it as a quoted shell variable, such as "$TITLE". In github-script use context.payload.',
        "A title with quotes and spaces must come out unchanged.",
        GITHUB,
        GITHUB_LAB,
        also=("Give the job only the permissions it needs.",),
    ),
    "stranger-code-run": _kind(
        "unsafe-workflow",
        829,
        "The workflow gets the code of a stranger's pull request and runs it.",
        "Does a person look at the code each time before the job runs?",
        "A stranger can run any code in the job and use its token and secrets.",
        "Run the code in a workflow for pull_request, which has no secrets. If a comment or label is needed, do that in a second workflow that never gets the code.",
        "A pull request from a copy of the project must not be able to read a secret.",
        GITHUB,
        also=("Set persist-credentials: false for actions/checkout.",),
    ),
    "stranger-code-fetched": _kind(
        "unsafe-workflow",
        829,
        "The workflow gets the code of a stranger's pull request while it has more rights.",
        "Does any later step run something from these files?",
        "If a later step runs one of the files, a stranger can use the token and secrets of the job.",
        "Get the code only in a workflow for pull_request, or read single files through the API.",
        "No step after the checkout may run a file of the pull request.",
        GITHUB,
        also=("Set persist-credentials: false for actions/checkout.",),
    ),
    "own-machine-for-strangers": _kind(
        "unsafe-workflow",
        829,
        "Pull requests run on a machine of your own.",
        "Is the project private, or does every outside pull request need approval?",
        "In a public project a stranger's pull request can run code on that machine and leave something behind.",
        "Use a runner of GitHub for pull requests, or a machine that is made new for each job.",
        "A pull request from a copy of the project must not reach the machine.",
        GITHUB,
    ),
    "all-write-rights": _kind(
        "unsafe-workflow",
        829,
        "The token of the workflow has every write right.",
        "Does every job need them?",
        "Any action or command in the workflow can change the project.",
        "Write permissions: contents: read at the top and add single rights to the job that needs them.",
        "The workflow must still pass.",
        GITHUB,
    ),
    "action-from-a-branch": _kind(
        "unsafe-workflow",
        829,
        "An action of someone else is used from a branch, so its code can change at any time.",
        "Do you trust everyone who can write to that project?",
        "Whoever controls that project can run code in your workflow.",
        "Name the full commit after the @ and keep the version in a comment.",
        "The line must end in 40 hexadecimal digits.",
        GITHUB,
    ),
    "action-from-a-branch-with-secrets": _kind(
        "unsafe-workflow",
        829,
        "An action of someone else is used from a branch, so its code can change at any time.",
        "Do you trust everyone who can write to that project?",
        "Whoever controls that project can run code in your workflow.",
        "Name the full commit after the @ and keep the version in a comment.",
        "The line must end in 40 hexadecimal digits.",
        GITHUB,
    ),
    "table-without-rules": _kind(
        "open-database-rules",
        284,
        "A Supabase table is made without row level security.",
        "Is the table reachable through the API?",
        "Anyone with the public key of the app can read and change every row, if the project gives new tables to the API, as older projects do.",
        "alter table ... enable row level security, then add a policy for each kind of access, such as using ((select auth.uid()) = user_id).",
        "A request with only the public key must return no rows.",
        SUPABASE,
        SUPABASE_API,
    ),
    "table-rules-disabled": _kind(
        "open-database-rules",
        284,
        "Row level security is switched off for a Supabase table.",
        "Is the table reachable through the API?",
        "Anyone with the public key of the app can read and change every row.",
        "Switch it on again with enable row level security and correct the policy that was in the way.",
        "A request with only the public key must return no rows.",
        SUPABASE,
    ),
    "policies-switched-off": _kind(
        "open-database-rules",
        284,
        "A Supabase table has policies, but row level security is not on, so they do nothing.",
        "Is the table reachable through the API?",
        "Anyone with the public key of the app can read and change every row.",
        "Add alter table ... enable row level security.",
        "A request with only the public key must return no rows.",
        SUPABASE,
    ),
    "policy-everyone-reads": _kind(
        "open-database-rules",
        284,
        "A policy lets everyone read all rows of a table.",
        "Is every column of this table meant for everyone?",
        "Strangers can read all rows, with every column.",
        "Compare the row with the user: using ((select auth.uid()) = user_id). Keep public columns in a table of their own.",
        "Signed in as another user, a request must not return the row.",
        SUPABASE,
    ),
    "policy-everyone-reads-private": _kind(
        "open-database-rules",
        284,
        "A policy lets everyone read all rows of a table.",
        "Is every column of this table meant for everyone?",
        "Strangers can read all rows, with every column.",
        "Compare the row with the user: using ((select auth.uid()) = user_id). Keep public columns in a table of their own.",
        "Signed in as another user, a request must not return the row.",
        SUPABASE,
    ),
    "policy-everyone-writes": _kind(
        "open-database-rules",
        284,
        "A policy lets others change or delete rows that are not theirs.",
        "Do other policies of the table keep strangers out?",
        "Others can change or delete the data of your users.",
        "Compare the row with the user in using and in with check. A policy for the server alone is not needed, because the service role passes all of them.",
        "Signed in as another user, a change must affect no rows.",
        SUPABASE,
    ),
    "policy-anyone-adds": _kind(
        "open-database-rules",
        284,
        "A policy lets others add any row, also in the name of someone else.",
        "Is this a form that is open on purpose, and is the owner of the row set by the server?",
        "Others can fill the table or add rows for other users.",
        "Use with check ((select auth.uid()) = user_id). For an open form add the row on the server, with a limit.",
        "A row with the id of another user must be refused.",
        SUPABASE,
    ),
    "policy-trusts-user-data": _kind(
        "open-database-rules",
        284,
        "A policy trusts user_metadata, which every user can change.",
        "Is it only used for something harmless?",
        "A user can write another role or team there and read or change the data of others.",
        "Keep roles in app_metadata or in a table that users cannot write to.",
        "After a user changes the own metadata, the same rows must be visible as before.",
        SUPABASE_LINT,
    ),
    "view-shows-accounts": _kind(
        "open-database-rules",
        284,
        "A view in the public schema reads the table of all accounts.",
        "Is the view closed to the public roles?",
        "Strangers can read the mail addresses and sign-in data of all users.",
        "Remove the view and copy only the needed columns to a table with row level security.",
        "A request with only the public key must return no rows.",
        SUPABASE_LINT,
    ),
    "view-without-rules": _kind(
        "open-database-rules",
        284,
        "A view reads a protected table with the rights of its maker, so the policies do not count.",
        "Is everything in this view meant for everyone?",
        "Strangers can read rows through the view that the policies of the table keep from them.",
        "Add with (security_invoker = on) to the view.",
        "A request with only the public key must return no rows.",
        SUPABASE,
    ),
    "public-bucket": _kind(
        "open-database-rules",
        284,
        "A storage bucket with a private sounding name is public.",
        "Are all files in it meant for everyone?",
        "Whoever knows or guesses an address can read the file without an account.",
        "Set public to false and hand out addresses with createSignedUrl.",
        "The public address of a file must not work.",
        (
            "Supabase, storage buckets",
            "https://supabase.com/docs/guides/storage/buckets/fundamentals",
            DAY,
        ),
    ),
    "function-without-sign-in": _kind(
        "missing-sign-in-check",
        306,
        "A Supabase function can be called without a sign-in check in front of it.",
        "Does the function check the caller itself, for example the signature of a webhook?",
        "Strangers can start the function as often as they like.",
        "Remove verify_jwt = false, or check the signature or the user in the first lines of the function.",
        "A call without a token must be refused.",
        (
            "Supabase, securing functions",
            "https://supabase.com/docs/guides/functions/auth",
            DAY,
        ),
    ),
    "rules-open-to-everyone": _kind(
        "open-database-rules",
        284,
        "A Firebase rule lets everyone write.",
        "Is it open on purpose?",
        "Strangers can change or delete data without an account.",
        "Compare the user with the owner: allow write: if request.auth != null && request.auth.uid == userId.",
        "In the emulator a write without an account must be refused.",
        FIREBASE,
    ),
    "rules-in-test-mode": _kind(
        "open-database-rules",
        284,
        "A Firebase rule from the test period lets everyone in until a day.",
        "Is the project already in use?",
        "Until that day strangers can read and change data without an account.",
        "Replace it with rules for each collection that compare the user with the owner.",
        "In the emulator a request without an account must be refused.",
        FIREBASE,
    ),
    "rules-everyone-reads": _kind(
        "open-database-rules",
        284,
        "A Firebase rule lets everyone read.",
        "Is everything stored there meant for everyone?",
        "Strangers can read and list the data without an account.",
        "Allow reading only to the owner, or keep public fields in a collection of their own.",
        "In the emulator a read without an account must be refused.",
        FIREBASE,
    ),
    "rules-everyone-reads-files": _kind(
        "open-database-rules",
        284,
        "A Firebase rule lets everyone read.",
        "Is everything stored there meant for everyone?",
        "Strangers can read and list the data without an account.",
        "Allow reading only to the owner, or keep public fields in a collection of their own.",
        "In the emulator a read without an account must be refused.",
        FIREBASE,
    ),
    "rules-everyone-reads-private": _kind(
        "open-database-rules",
        284,
        "A Firebase rule lets everyone read.",
        "Is everything stored there meant for everyone?",
        "Strangers can read and list the data without an account.",
        "Allow reading only to the owner, or keep public fields in a collection of their own.",
        "In the emulator a read without an account must be refused.",
        FIREBASE,
    ),
    "rules-any-account": _kind(
        "open-database-rules",
        284,
        "A Firebase rule asks only for an account, not for whose data it is.",
        "May every user see and change this data?",
        "Anyone who makes an account can reach the data of other users.",
        "Also compare the owner: request.auth.uid == userId, or the owner field of resource.data.",
        "In the emulator a request by another user must be refused.",
        FIREBASE,
    ),
    "rules-anyone-adds": _kind(
        "open-database-rules",
        284,
        "A Firebase rule lets everyone add entries without an account.",
        "Is this a form that is open on purpose?",
        "Strangers can fill the database and raise its cost.",
        "Ask for an account, limit the fields and their size in the rule, or use App Check.",
        "In the emulator an entry without an account must be refused.",
        FIREBASE,
    ),
    "any-origin-with-cookies": _kind(
        "unsafe-cookie-or-cors",
        942,
        "The headers allow every site and cookies at the same time.",
        "Does any other site need this?",
        "It does not work as written. Whoever repairs it by repeating the caller's address opens it to every site.",
        "Name the one site that may call, or remove the header.",
        "A call from another site must be refused by the browser.",
        (
            "MDN, credentials with a wildcard",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS/Errors/CORSNotSupportingCredentials",
            DAY,
        ),
    ),
    "secret-for-the-browser": _kind(
        "secret-in-code",
        200,
        "A variable with the name of a secret is listed under env in the Next.js settings, which puts it into the browser code wherever a page uses it.",
        "Does any code of a page use this variable?",
        "Everyone who opens the page could read the secret.",
        "Remove it from env. Code on the server can read process.env without it.",
        "Search the folder .next/static for the value after a build.",
        (
            "Next.js, env",
            "https://nextjs.org/docs/app/api-reference/config/next-config-js/env",
            DAY,
        ),
    ),
    "every-origin-with-cookies": _kind(
        "unsafe-cookie-or-cors",
        942,
        "The headers repeat the address of any calling site and allow cookies.",
        "Does a condition in front of it name the allowed sites?",
        "Any site that a signed-in visitor opens can read the answers made for this visitor.",
        "Compare $http_origin with a list in a map block and send the header only for those sites.",
        "A call from another site must come back without the header.",
        (
            "MDN, Access-Control-Allow-Origin",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin",
            DAY,
        ),
    ),
    "https-not-forced": _kind(
        "unsafe-transport",
        319,
        "The host also answers over plain http and does not send visitors to https.",
        "Does the app send visitors to https itself?",
        "Someone in the same network can read passwords and cookies.",
        "Set force_https = true.",
        "A request to the http address must be answered with a redirect to https.",
        (
            "Fly.io, configuration",
            "https://fly.io/docs/reference/configuration/",
            DAY,
        ),
    ),
    "no-frame-rule": _kind(
        "missing-frame-or-content-rule",
        1021,
        "No file of this app sets frame-ancestors or X-Frame-Options.",
        "Does the host set the header?",
        "Another site can show the app inside a page of its own and lead users to click in it.",
        "Send Content-Security-Policy: frame-ancestors 'self' with every page. In Next.js use headers() in next.config, on Vercel headers in vercel.json.",
        "The answer to a page request must show the header.",
        NEXT,
    ),
}

STRANGERS = frozenset(
    (
        *("open-database-without-password", "workflow-injection", "stranger-code-run"),
        *("table-without-rules", "table-rules-disabled", "policies-switched-off"),
        *("policy-everyone-reads-private", "policy-everyone-writes"),
        *("policy-trusts-user-data", "view-shows-accounts", "rules-open-to-everyone"),
        *("rules-in-test-mode", "rules-everyone-reads-private"),
    )
)
HARDENING = frozenset(
    (
        *("runs-as-root", "container-guard-off", "host-namespace", "all-write-rights"),
        *("action-from-a-branch", "policy-everyone-reads", "rules-everyone-reads"),
        *("any-origin-with-cookies", "no-frame-rule"),
    )
)
# Here a person or a commit stands in between if the result is only a check.
STOPPED = ("workflow-injection", "stranger-code-run")


def severity(kind, certainty, facts=()):
    """high: strangers reach data or run code. low: hardening. medium: between them."""
    if kind in HARDENING or "development-only" in facts or "read-only" in facts:
        return LOW
    if kind in STRANGERS:
        stopped = kind in STOPPED and certainty == CHECK
        return MEDIUM if stopped or "needs-sign-in" in facts else HIGH
    return LOW if kind == "policy-anyone-adds" and "needs-sign-in" in facts else MEDIUM
