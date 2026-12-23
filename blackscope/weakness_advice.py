"""What each class of the weakness scan means, in fixed words, with dated sources.

One rule of the contract can hold different mistakes, such as a cookie without its
marks and a missing check against cross-site requests. Each gets its own advice here,
chosen by the CWE number. The fixes for frameworks and libraries are in
weakness_fixes_javascript, weakness_fixes_python and weakness_fixes_others.
Every source was opened and read on the date in CHECKED. Read it again before that date
is changed.
"""

from typing import NamedTuple

from .weakness import HIGH, LOW, MEDIUM

CHECKED = "2026-12-22"

CWE = "https://cwe.mitre.org/data/definitions/"
OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/"
MDN = "https://developer.mozilla.org/en-US/docs/Web/"
GITHUB = "https://docs.github.com/en/"
# id: (title, address). Sources of single libraries stand beside their fixes.
SOURCES = {
    "cwe-89": ("CWE-89, SQL injection", CWE + "89.html"),
    "cwe-943": ("CWE-943, injection into a data query", CWE + "943.html"),
    "cwe-78": ("CWE-78, operating system command injection", CWE + "78.html"),
    "cwe-94": ("CWE-94, code injection", CWE + "94.html"),
    "cwe-1336": ("CWE-1336, template injection", CWE + "1336.html"),
    "cwe-22": ("CWE-22, path traversal", CWE + "22.html"),
    "cwe-918": ("CWE-918, server-side request forgery", CWE + "918.html"),
    "cwe-79": ("CWE-79, cross-site scripting", CWE + "79.html"),
    "cwe-601": ("CWE-601, open redirect", CWE + "601.html"),
    "cwe-502": ("CWE-502, unsafe deserialization", CWE + "502.html"),
    "cwe-611": ("CWE-611, outside XML entities", CWE + "611.html"),
    "cwe-862": ("CWE-862, missing authorization", CWE + "862.html"),
    "cwe-863": ("CWE-863, incorrect authorization", CWE + "863.html"),
    "cwe-269": ("CWE-269, improper handling of rights", CWE + "269.html"),
    "cwe-639": ("CWE-639, record chosen by the user", CWE + "639.html"),
    "cwe-347": ("CWE-347, signature not checked", CWE + "347.html"),
    "cwe-345": ("CWE-345, authenticity not checked", CWE + "345.html"),
    "cwe-798": ("CWE-798, hard-coded credentials", CWE + "798.html"),
    "cwe-200": ("CWE-200, exposure of private data", CWE + "200.html"),
    "cwe-284": ("CWE-284, improper access control", CWE + "284.html"),
    "cwe-295": ("CWE-295, certificate not checked", CWE + "295.html"),
    "cwe-319": ("CWE-319, private data sent in the clear", CWE + "319.html"),
    "cwe-614": ("CWE-614, cookie without Secure", CWE + "614.html"),
    "cwe-1004": ("CWE-1004, cookie without HttpOnly", CWE + "1004.html"),
    "cwe-942": ("CWE-942, cross-origin policy too open", CWE + "942.html"),
    "cwe-352": ("CWE-352, cross-site request forgery", CWE + "352.html"),
    "cwe-1021": ("CWE-1021, page in a foreign frame", CWE + "1021.html"),
    "cwe-307": ("CWE-307, no limit on login attempts", CWE + "307.html"),
    "cwe-348": ("CWE-348, less trusted source", CWE + "348.html"),
    "cwe-338": ("CWE-338, weak random numbers", CWE + "338.html"),
    "cwe-489": ("CWE-489, debug code active", CWE + "489.html"),
    "cwe-209": ("CWE-209, error message with private data", CWE + "209.html"),
    "cwe-250": ("CWE-250, more rights than needed", CWE + "250.html"),
    "cwe-538": ("CWE-538, private data in a file others can read", CWE + "538.html"),
    "cwe-829": ("CWE-829, code from an untrusted source", CWE + "829.html"),
    "cwe-1395": ("CWE-1395, vulnerable dependency", CWE + "1395.html"),
    "cwe-602": ("CWE-602, server rule enforced by the client", CWE + "602.html"),
    "cwe-915": ("CWE-915, uncontrolled change of object fields", CWE + "915.html"),
    "cwe-434": ("CWE-434, dangerous file upload", CWE + "434.html"),
    "cwe-400": ("CWE-400, uncontrolled resource use", CWE + "400.html"),
    "cwe-532": ("CWE-532, private data in a log", CWE + "532.html"),
    "owasp-ssrf": (
        "OWASP cheat sheet, server-side request forgery",
        OWASP + "Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
    ),
    "owasp-upload": (
        "OWASP cheat sheet, file upload",
        OWASP + "File_Upload_Cheat_Sheet.html",
    ),
    "owasp-csrf": (
        "OWASP cheat sheet, cross-site request forgery",
        OWASP + "Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
    ),
    "owasp-command": (
        "OWASP cheat sheet, command injection",
        OWASP + "OS_Command_Injection_Defense_Cheat_Sheet.html",
    ),
    "owasp-xss": (
        "OWASP cheat sheet, cross-site scripting",
        OWASP + "Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
    ),
    "mdn-set-cookie": (
        "MDN, Set-Cookie",
        MDN + "HTTP/Reference/Headers/Set-Cookie",
    ),
    "mdn-cors": ("MDN, cross-origin requests", MDN + "HTTP/Guides/CORS"),
    "mdn-frame-ancestors": (
        "MDN, frame-ancestors",
        MDN + "HTTP/Reference/Headers/Content-Security-Policy/frame-ancestors",
    ),
    "github-history": (
        "GitHub, removing sensitive data from a repository",
        GITHUB
        + "authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository",
    ),
    "github-push-protection": (
        "GitHub, push protection for secrets",
        GITHUB + "code-security/concepts/secret-security/push-protection",
    ),
    "github-secure-use": (
        "GitHub Actions, secure use",
        GITHUB + "actions/reference/security/secure-use",
    ),
    "github-target": (
        "GitHub Actions, using pull_request_target",
        GITHUB + "actions/reference/security/securely-using-pull_request_target",
    ),
    "github-webhooks": (
        "GitHub, validating webhooks",
        "https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries",
    ),
    "stripe-webhooks": ("Stripe, webhooks", "https://docs.stripe.com/webhooks"),
    "stripe-signature": (
        "Stripe, webhook signature",
        "https://docs.stripe.com/webhooks/signature",
    ),
    "mongodb-operators": (
        "MongoDB, query operators",
        "https://www.mongodb.com/docs/manual/reference/mql/query-predicates/",
    ),
}


class Advice(NamedTuple):
    """What to say about one mistake. rule and cwes say when it is chosen."""

    rule: str
    cwes: tuple
    level: str
    reason: str
    title: str
    why: str
    harm: str
    replacement: str
    first_step: str
    also_change: tuple
    check: str
    avoid: tuple
    sources: tuple


OWN_DATA = "Test only your own copy, with made-up data. Never try this on a system of somebody else."
LOGS = "Look in the logs for signs that somebody already used it. Keep the logs before you change anything."
NO_BLOCKLIST = "Do not remove or replace single characters in the input instead. Such lists always miss something."
# An honest "it is meant to be so" does not make a place safe, so each cause names in
# STAYS what must be true.
FIRST = "Where a place has a question, answer it first."
ANSWER = "That it is meant to be so is not enough. The place may stay as it is only if {}. Then write the reason next to the code. If that is not so, or if nobody knows, repair it. Code that nothing uses any more can be removed instead."
SERVICE = "Does another service, such as one for payments, send messages to this address? Then it stays open for that service, but it must check the signature of every message before it does anything else. Use the library of that service and the raw body, and refuse a wrong signature with 401."

# The order of this table decides between results of equal severity.
ADVICE = {
    "stop-running-input-as-command": Advice(
        "command-injection",
        (78,),
        HIGH,
        "A stranger can run commands on your server.",
        "Do not build shell commands from input",
        "What a visitor types becomes part of a command line that your server runs.",
        "A stranger could run any program on the server, read every file and secret it can reach, and change your data.",
        "Start the program directly, without a shell, and pass the input as one separate argument. The name of the program and its options stay fixed in the code. Often a library or a function of the language does the same work without another program.",
        "Write down which values of the command come from outside, and which values are really needed.",
        (
            "An input that begins with a hyphen can still be read as an option. Put -- before it if the program knows that sign, or refuse such input.",
            "A value can also mean something else to the program, such as an address in place of a version. Check that it has the form you expect.",
            "Run the server with an account that has few rights.",
            LOGS,
        ),
        "In a test, use a file name with a space, a quote and a semicolon, such as: a b'; c.txt. The program must treat it as one name. Then test normal input again. "
        + OWN_DATA,
        (
            NO_BLOCKLIST,
            "Do not switch the shell back on because a pipe or a star no longer works. Do that part in the code.",
        ),
        ("cwe-78", "owasp-command"),
    ),
    "stop-running-input-as-code": Advice(
        "code-injection",
        (94,),
        HIGH,
        "A stranger can run code in your program.",
        "Do not run input as code",
        "What a visitor sends is run as part of your program.",
        "A stranger could do everything your program can do: read its secrets, read and change the database, and take over the server.",
        "Read data with a parser for data, such as JSON. If the visitor chooses an action, look the name up in a fixed table of functions. There is no safe way to run text from a visitor as code in the same program.",
        "Write down what the visitor is really supposed to choose or send at this place.",
        (
            "Stored formulas or scripts of users need a small language of their own with a parser, or a separate machine without secrets.",
            LOGS,
        ),
        "Send normal values and check that the result is the same as before. Send a small calculation such as 1+1 where text is expected: it must come back as text or be refused, not as 2. "
        + OWN_DATA,
        (
            NO_BLOCKLIST,
            "Do not rely on removing built-in names or on the vm module of Node.js. Its documentation says that it is not a protection.",
        ),
        ("cwe-94",),
    ),
    "keep-input-out-of-templates": Advice(
        "code-injection",
        (1336,),
        HIGH,
        "A stranger can often run code through the template engine.",
        "Keep input out of the source of templates",
        "What a visitor sends becomes part of the template itself, not only a value shown in it.",
        "A stranger could write instructions for the template engine, read secrets of the program and in many engines run code on the server.",
        "Keep every template fixed in the project. Pass the input as a named value, which the engine then shows as text.",
        "Find where the template text is put together, and list the values in it that come from outside.",
        (
            "If customers may write templates, use an engine without access to code, and run it apart from your secrets.",
            LOGS,
        ),
        "Send {{ 7 * 7 }} as the value, in the notation of your engine. The page must show exactly that text and not 49. "
        + OWN_DATA,
        (
            NO_BLOCKLIST,
            "Do not hand the whole query or body of the request to the template as its values. Name each one.",
        ),
        ("cwe-1336",),
    ),
    "use-query-parameters": Advice(
        "sql-injection",
        (89,),
        HIGH,
        "A stranger can read or change the database.",
        "Keep input out of the text of SQL commands",
        "What a visitor types becomes part of the command that your app sends to the database.",
        "A stranger could read the data of all customers, change or delete it, or sign in as somebody else.",
        "Write the command as fixed text with placeholders, and give the values to the database library separately. Placeholders stand for values only. If a visitor chooses a column or the sort order, look it up in a fixed list in the code.",
        "Mark in each command which parts come from outside. Values become placeholders, names come from a fixed list.",
        (
            "Search for the same way of building commands in the rest of the project, also in reports, exports and admin pages.",
            "Give the app a database user that can do only what the app needs.",
            LOGS,
        ),
        "Search for a name with an apostrophe, such as O'Brien. It must be found and must not cause an error. Then test every sort order and filter. "
        + OWN_DATA,
        (
            NO_BLOCKLIST,
            "Do not put quotes around a placeholder. It would become plain text.",
            "Do not escape values by hand.",
        ),
        ("cwe-89",),
    ),
    "allow-only-plain-values-in-filters": Advice(
        "sql-injection",
        (943,),
        HIGH,
        "A stranger can change what the query asks for.",
        "Accept only plain values in database filters",
        "The app puts what a visitor sends into a database filter without checking that it is a plain value.",
        "A stranger could send a condition in place of a value, for example one that is always true, and so sign in without a password or read the records of others.",
        "Check that each value has the type you expect, such as text or a number, before it goes into the filter. Build the filter field by field, and never use the whole body of the request as the filter. If the library takes the filter as text, do not put input into this text.",
        "List the fields that a visitor may filter by, and the type of each.",
        (
            "Check the same for updates: an update document from a visitor can carry operators too.",
            LOGS,
        ),
        'Send an object in place of the text, for example {"email": {"a": 1}}. The answer must be a clear refusal such as status 400. Then test a normal sign-in. '
        + OWN_DATA,
        ("Do not only look for a dollar sign at the start of names. Check the type.",),
        ("cwe-943",),
    ),
    "keep-paths-in-their-folder": Advice(
        "path-traversal",
        (22,),
        HIGH,
        "A stranger can read or write files outside the folder.",
        "Keep file names from input inside one folder",
        "A visitor, or a name inside an archive, chooses which file your app opens.",
        "A stranger could read settings and secrets of the server, or overwrite files of the app.",
        "Give files your own names, such as a random ID kept in the database. If the name must come from outside, work out the full path first and check that it is still inside the one folder that is meant for it.",
        "Decide which folder the files belong to. It must hold nothing else, above all no code and no settings.",
        (
            "Links inside the folder can lead out of it. Do not let visitors create links there.",
            "For archives, also limit the number of files and the total size after unpacking.",
            "Check also who may read which file. A path inside the folder can still be a file of somebody else.",
            LOGS,
        ),
        "Ask for a normal file: it must work. Ask for ../ followed by a file you made one folder higher: it must be refused. Try the same written as %2e%2e%2f and with a full path. "
        + OWN_DATA,
        (
            NO_BLOCKLIST,
            "Do not compare only the beginning of the path as text. The folder /data/files also begins /data/files-private.",
        ),
        ("cwe-22",),
    ),
    "limit-addresses-the-server-calls": Advice(
        "ssrf",
        (918,),
        MEDIUM,
        "A stranger can make the server call other addresses. What that opens depends on your network.",
        "Decide in the code which addresses the server may call",
        "A visitor chooses the address that your server connects to.",
        "A stranger could use your server to reach systems that are closed to the outside, such as admin pages, databases or the service of a cloud provider that hands out access keys.",
        "Compare the host with a fixed list in the code, allow only https, and refuse redirects, because a redirect leads to an unchecked address. If visitors must be able to name any address, for example for webhooks, a check of the name is not enough: resolve the name, refuse every address that is not public, connect to exactly the address you checked, and block internal addresses for this program in the network as well.",
        "Write down which hosts this place really has to reach. Often it is one, and then only a part of the path needs to come from the visitor.",
        (
            "If only a part of the host name comes from the visitor, such as a region or a customer, take it from a fixed list too.",
            "If your cloud provider offers it, require a session token for its metadata service.",
            "Set a time limit and a size limit for the answer.",
            LOGS,
        ),
        "In a test, call an allowed host: it must work. Then name another host, http in place of https, and an allowed host that answers with a redirect: each must be refused before or instead of a second request. "
        + OWN_DATA,
        (
            "Do not check only the beginning or the end of the address as text. https://api.example.com.example.net begins like an allowed one.",
            "Where a fixed list is possible, do not try to list all forbidden addresses in place of the allowed ones. There are many ways to write the same address.",
        ),
        ("cwe-918", "owasp-ssrf"),
    ),
    "show-input-as-text": Advice(
        "xss",
        (79,),
        HIGH,
        "A script of a stranger runs in the session of whoever opens the page.",
        "Show input as text, not as markup",
        "What one person types is put into a page as markup, so the browser of the next person runs it.",
        "A stranger could act as every visitor who opens the page, for example change their email address, read their data or take over an admin account.",
        "Let the framework show the value as text, which all of them do by default. If people may really use markup, clean it with a maintained library right before it is shown.",
        "Decide for each place whether markup is needed at all. In most cases it is not.",
        (
            "Values that are already stored are shown again. The change must be where they are shown, not only where they are entered.",
            "A link from a visitor can begin with javascript: and run code. Allow only addresses that begin with https: or http:.",
            "A content security policy limits the harm of the next mistake. It does not replace this fix.",
        ),
        'Save the text <b>test</b> & "quotes" and open the page. You must see exactly these characters, not bold text. If markup is allowed, check that <b> still works and that an attribute such as onclick is gone from the page source. '
        + OWN_DATA,
        (
            NO_BLOCKLIST,
            "Do not write your own cleaner for markup.",
            "Do not change the text after it was cleaned.",
        ),
        ("cwe-79", "owasp-xss"),
    ),
    "replace-unsafe-loader": Advice(
        "unsafe-deserialization",
        (502,),
        HIGH,
        "Data from a stranger can start code while it is loaded.",
        "Load data with a loader that cannot run code",
        "The app loads data with a function that can run code hidden in that data.",
        "A stranger who can send or change this data could run code on your server.",
        "Use a format that holds only data, such as JSON, and check the fields after loading. For formats that you cannot change, use the restricted loader named below.",
        "Find out who can write this data: visitors, a cache, a queue, a shared folder, or only your own program.",
        (
            "Stored data in the old format must be converted once, on a machine without secrets, from a copy you trust.",
            "Everybody who writes the data must change to the new format at the same time, or the reader must accept only new data from a fixed day.",
        ),
        "Load a normal file or message and compare the result with before. Then load a file in the old format: it must be refused with an error, not loaded. "
        + OWN_DATA,
        (
            "Do not check the data after the unsafe loader has read it. The code would already have run.",
        ),
        ("cwe-502",),
    ),
    "close-xml-parser": Advice(
        "unsafe-deserialization",
        (611,),
        HIGH,
        "An XML text from a stranger can read files of your server.",
        "Forbid document types in the XML parser",
        "The app reads XML from outside with a parser that also loads what the text points to.",
        "A stranger could read files of your server, or make it send requests to machines inside your network.",
        "Switch off document types before the first text is read. Then the parser refuses every text that defines entities of its own.",
        "Find out who can send this XML, and whether any real sender uses a document type.",
        ("A sender whose XML begins with a document type is refused afterwards.",),
        "Load a normal XML text and compare the result with before. Then load one with a document type: it must be refused with an error. "
        + OWN_DATA,
        (
            "Do not look for the word ENTITY in the text. It can be written in another encoding.",
        ),
        ("cwe-611",),
    ),
    "check-sign-in": Advice(
        "missing-sign-in-check",
        (306, 862),
        HIGH,
        "Everybody who knows the address can use it.",
        "Check the sign-in inside every route that needs one",
        "This route or action reads or changes private data, starts a program or writes a file, and no check of who is asking was seen.",
        "A stranger who knows or guesses the address could do the same without an account.",
        "Check the session on the server at the start of the route or action, or in one place that all private routes pass. Hiding a button or redirecting in the page is no protection, because the address can be called directly.",
        "Write down for each route who may use it: everybody, every signed-in person, or admins only.",
        (
            "A check of who is asking is only half of it. Then check that this person may see or change this record.",
            "Admin routes need a check of the role as well, read from your own database or the checked session.",
            "Sign-in, sign-up and health checks stay open on purpose. A webhook has no sign-in, but it must check the signature of the sender. For the rest, close everything by default and open single routes.",
            LOGS,
        ),
        "Call the route without a session: the answer must be 401 or a redirect to the sign-in, and nothing may have changed. Call it with a session: it must work as before. Keep both as tests. "
        + OWN_DATA,
        (
            "Do not trust a user ID, role or email that comes in the body, the address or a plain cookie.",
            "Do not close routes that must stay open, such as the sign-in itself or a webhook with its own signature.",
        ),
        ("cwe-862",),
    ),
    "check-role": Advice(
        "missing-role-check",
        (862, 863, 269),
        MEDIUM,
        "It needs an account. If everybody can sign up, many people have one.",
        "Check the role inside every route that needs one",
        "The app checks that somebody is signed in, but not that this person may do this.",
        "Anybody with an ordinary account could use functions that are meant for admins or for people with a special right.",
        "Read the role of the signed-in user on the server, from your own database or a checked session, and refuse with 403 if it does not fit. Do it in one place for a whole group of routes.",
        "Write down for each route which role it needs. Look at routes next to it that already check one, and use the same function.",
        (
            "Hiding the button for others is good for them, but it is no protection.",
            "If a role is taken away, it must count at once. A role inside a token stays until the token ends.",
            LOGS,
        ),
        "Make one test user with the role and one without. With the role it must work as before. Without it the answer must be 403 and nothing may have changed. Keep both as tests. "
        + OWN_DATA,
        (
            "Do not take the role from the body, the address or a plain cookie.",
            "Do not compare the role in the page only.",
        ),
        ("cwe-862", "cwe-863", "cwe-269"),
    ),
    "tie-record-to-user": Advice(
        "missing-owner-check",
        (639,),
        MEDIUM,
        "It needs an account. If everybody can sign up, treat it as high.",
        "Tie each record to the signed-in user",
        "The app takes the ID of a record from the request and does not check that the record belongs to the person who asks.",
        "Anybody with an account could change the ID in the address and read, change or delete the records of other customers.",
        "Put the ID of the signed-in user, taken from the session, into the same query as the ID of the record. Then a foreign record is simply not found.",
        "Write down for each kind of record who may read and who may change it. Some records are meant for everybody.",
        (
            "Do the same for every action on this kind of record: read, change, delete, export and file download.",
            "For teams, compare the membership from the database in place of the single owner.",
            "If only admins may use a route, the missing check is that of the role, not of the owner.",
            LOGS,
        ),
        "Make two test users. Create a record with the first. Ask for it, change it and delete it with the second: each must answer 404, and the record must be unchanged. Then do the same with the first user: it must work. "
        + OWN_DATA,
        (
            "Do not rely on long or random IDs. They end up in links, logs and messages.",
            "Do not take the user ID from the request.",
        ),
        ("cwe-639",),
    ),
    "verify-token": Advice(
        "unverified-token-or-webhook",
        (347,),
        HIGH,
        "A stranger can write a token and be taken for somebody else.",
        "Check the signature of every token",
        "The app reads who somebody is from a token without checking that the token is genuine.",
        "A stranger could write a token with any user ID or role and be signed in as that person, also as an admin.",
        "Use the function of the library that verifies, not the one that only decodes. Name the one algorithm you expect, and check the issuer, the audience and the end date.",
        "Find out who signs these tokens, with which algorithm, and where the key or the address of the public keys comes from.",
        (
            "Tokens without an end date stay valid forever. Give new ones an end and require it.",
            "The addresses for issuer and audience in an example are made up. Use what the service that signs the tokens writes into iss and aud. Its settings or its documentation name both.",
            "If your own app signs the tokens and writes no iss and aud, write both into new ones first, and require them when the old ones have run out. If you require them at once, everybody must sign in again. Check the signature, the algorithm and the end date from the start.",
            "The key belongs in the settings of the server, not in the code.",
        ),
        "Sign in as usual: it must work. Change one letter in the middle part of the token: it must be refused. Also try an expired token, and one signed with another key. "
        + OWN_DATA,
        (
            "Do not let the token choose its own algorithm.",
            "Do not go on with the decoded content when the check fails.",
        ),
        ("cwe-347",),
    ),
    "verify-webhook": Advice(
        "unverified-token-or-webhook",
        (345,),
        HIGH,
        "A stranger can send a message that your app believes.",
        "Check the signature of every webhook",
        "The app believes every message that arrives at this address, without checking who sent it.",
        "A stranger could report a payment that never happened, or create and delete accounts.",
        "Check the signature of the sender with its own library before you use the content. The signature covers the exact bytes that were sent, so read the raw body first and parse it only after the check.",
        "Look up in the settings of the sender where the signing secret of this webhook is. Put it into the settings of the server. The user does this, not the assistant.",
        (
            "If the secret is missing or empty, the app must refuse every message. With an empty secret everybody can calculate the signature.",
            "The same message can arrive twice. Store the ID of each message and do nothing the second time.",
            "A webhook has no session, so it must stay open for the sender. The signature is its sign-in check.",
        ),
        "Send a test message from the dashboard or tool of the sender: it must work. Send the same content without a signature, and once with one letter changed: both must answer 400 or 401, and nothing may have changed.",
        (
            "Do not parse the body and turn it back into text before the check. The bytes would differ.",
            "Do not compare signatures with == or ===.",
        ),
        ("cwe-345",),
    ),
    "remove-secret-from-code": Advice(
        "secret-in-code",
        (798,),
        HIGH,
        "Everybody who gets the code or its history has the secret.",
        "Replace the secret and take it out of the code",
        "A password, key or token is written in the code.",
        "Everybody who can see the code now, or could see it earlier, could use the secret: for example read the database, send mail in your name or cause costs.",
        "Make a new secret at the service it belongs to, put it into the settings of the server, and switch the old one off. Removing it from the code alone does not help, because it stays in the Git history and in every copy.",
        "Find out which service the secret belongs to and who can replace it. The user replaces it. The assistant never sees the new value.",
        (
            "Order: make the new secret, bring it into the settings of the server, publish the changed code, check that it works, then switch the old one off at the service.",
            "If strangers could have seen the code, switch the old one off at once, even if something stops working for a short time.",
            "Look in the log of the service for use that was not yours.",
            "Once the old secret no longer works, the Git history usually does not need to be rewritten. If it cannot be replaced, or if it is personal data, follow the guide of GitHub under SOURCES and tell everybody who has a copy.",
            "Search for the same value in other files, settings and chat messages.",
            "Add .env to .gitignore, and keep an example file with the names only.",
        ),
        "Start the app without the setting: it must stop, or answer only with errors, and its log must name the missing setting, but no value. If the project has a build, run it without the setting too: it must still work. Start it with the new secret: it must work. Check at the service that the old one is refused.",
        (
            "Do not print the old or the new value, also not in a test, a commit message or a chat.",
            "Do not move the secret into another file that is committed.",
            "Do not keep the old value as a default if the setting is missing.",
        ),
        ("cwe-798", "github-history", "github-push-protection"),
    ),
    "keep-secret-on-server": Advice(
        "secret-in-code",
        (200,),
        HIGH,
        "Everybody who opens the page can read the secret.",
        "Keep server secrets out of the browser",
        "A secret that belongs on the server is built into the code that every visitor downloads.",
        "Every visitor can read it with the tools of the browser and use it like your own server.",
        "Make a new secret, because the old one is already public. Keep it on the server only, and let the page call a route of your own, which uses the secret.",
        "Find out whether this value is really secret. Some keys are made for the browser, such as the publishable keys of Stripe and Supabase. Those may stay.",
        (
            "Replace the secret at the service. Changing the name of the setting is not enough.",
            "Publish the app again. Old builds and caches still hold the old value.",
            "The new route needs a sign-in check, or strangers use your account through it. A form that visitors without an account use, such as a newsletter, must stay open and needs a limit instead.",
        ),
        "Build the app, then search the files for the browser for the name of the setting and the beginning of the key: nothing may be found. Then check that the feature still works.",
        (
            "Do not hide the value by splitting or encoding it.",
            "Do not print the value while you search.",
        ),
        ("cwe-200", "cwe-798"),
    ),
    "close-database-rules": Advice(
        "open-database-rules",
        (284,),
        HIGH,
        "Everybody who opens the app has the address and key to call the database directly.",
        "Close the rules of the database and the file storage",
        "The browser talks to this database or storage directly, and its rules let everybody in.",
        "A stranger could read, change or delete all data, without using your app at all.",
        "Close everything first, then allow exactly what each signed-in person needs, mostly their own records.",
        "Write down for each table or folder who may read, create, change and delete.",
        (
            "Changing the file is not enough. The new rules must be published to the running project.",
            "Test the app after closing. Features that relied on open rules will stop until they have a rule of their own.",
            LOGS,
        ),
        "Use a test project. Ask for the data without signing in: nothing may come back. Sign in as one user and ask for the records of another: nothing may come back. Then check that own records can be read, created, changed and deleted.",
        (
            "Do not allow everybody who is signed in to do everything. Anybody can make an account.",
            "Do not use the secret key of the server in the browser to get around the rules.",
        ),
        ("cwe-284",),
    ),
    "close-cross-origin": Advice(
        "unsafe-cookie-or-cors",
        (942,),
        MEDIUM,
        "A signed-in person must open a page of the stranger, and the browser must send the cookie there.",
        "Allow only your own sites to read answers with cookies",
        "Every website may send requests with the session of your visitor and read the answers.",
        "If a signed-in person opens a page of a stranger, that page could read their data from your app and act for them.",
        "Name the exact addresses of your own front ends. If the page and the server have the same address, remove these settings completely.",
        "List the sites that really need to call this server with a session.",
        (
            "Addresses for development belong in the settings for development only.",
            "Websockets do not follow these rules. Compare the header Origin yourself when one is opened.",
        ),
        "Send a request with the header Origin: https://other.example. The answer must not have Access-Control-Allow-Origin with that address. Then use your own front end: it must work.",
        (
            "Do not send back whatever Origin the request had.",
            "Do not compare only the end or a part of the address.",
        ),
        ("cwe-942", "mdn-cors"),
    ),
    "set-price-on-server": Advice(
        "client-decides",
        (602,),
        HIGH,
        "A stranger can choose the price, the role or the owner.",
        "Decide prices, roles and owners on the server",
        "The app takes a price, a role or another protected value from what the browser sends.",
        "A stranger could pay one cent, make their own account an admin or create records in the name of others.",
        "Take only the choice from the request, such as the ID of the product and the number. Look up the price in your database or at the payment service, and take the user from the session.",
        "List each protected value that this route reads from the request, and where the true value is stored.",
        (
            "Check the number too: a whole number, at least 1, with an upper limit.",
            "Deliver only after the payment service has confirmed the amount, with a checked webhook.",
            "Look for past orders whose price does not fit.",
        ),
        "Send a normal order: the price must be right. Send the same order with an extra field price or role: it must be refused or ignored, and the stored value must be yours. "
        + OWN_DATA,
        ("Do not only compare the price from the browser with a minimum.",),
        ("cwe-602",),
    ),
    "name-allowed-fields": Advice(
        "client-decides",
        (915,),
        HIGH,
        "A stranger can set fields that you never offered.",
        "Store only the fields you name",
        "The app writes everything from the request into a record.",
        "A stranger could add a field such as a role, a balance or the owner to the request, and the app would store it.",
        "Name each field that may be changed, one by one or in a schema that refuses all others. Take protected fields from the session or the database.",
        "List the fields that the form really has.",
        (
            "Do it for creating and for changing.",
            "If a route changes a role or another right on purpose, put the check of the role in front of this route and of every route that relies on that role. A list of allowed roles is not enough, because everybody could choose one from the list for themselves.",
            "Look in the database for values that nobody should have set, such as extra admins.",
        ),
        "Send the normal form: it must be saved. Send it with an extra field, for example role or ownerId: it must be refused or ignored, and the record must be unchanged. Where a role can be changed, try it as an ordinary user: the answer must be 403. "
        + OWN_DATA,
        (
            "Do not remove single forbidden fields. The next new column would be open again.",
        ),
        ("cwe-915",),
    ),
    "return-only-public-fields": Advice(
        "private-data-exposed",
        (200,),
        HIGH,
        "The data goes to whoever asks.",
        "Return only the fields that the page needs",
        "The app sends whole records to the browser, with fields such as password hashes or tokens.",
        "A stranger could read these fields in the answer, even if the page does not show them, and use them to take over accounts.",
        "Name the fields to return, already in the query. Mark private fields so that they are left out by default.",
        "Write down which fields the page shows. Everything else stays on the server.",
        (
            "If password hashes or tokens were sent out, treat them as known: end the sessions, replace the tokens and ask for new passwords.",
            "Check lists, search, exports and error answers for the same records.",
        ),
        "Call the route and read the raw answer: only the named fields may be there. Write a test that compares the names of the fields with a fixed list, so that a new column does not slip in.",
        ("Do not remove fields in the browser. They have already arrived there.",),
        ("cwe-200",),
    ),
    "do-not-run-foreign-code": Advice(
        "unsafe-workflow",
        (829,),
        HIGH,
        "A stranger can open a pull request and get your secrets or write rights.",
        "Do not run code of strangers with secrets or write rights",
        "A workflow fetches code from a pull request and runs it while it has your secrets or may write to the repository.",
        "A stranger could send a pull request whose tests or install scripts read the secrets, change the code or publish a package in your name.",
        "Use the event pull_request to build and test. It gives code from forks no secrets and only read rights. Do work that needs secrets in a separate workflow that never runs code from the pull request.",
        "Find out which step needs the secret or the write rights, and whether it needs the code of the pull request at all.",
        (
            "Give the token only the rights it needs, with permissions at the top of the workflow.",
            "Treat files and artifacts from a pull request as data also in workflow_run.",
            "Do not run pull requests of strangers on a machine of your own. It can keep changes after the job.",
            "If strangers could already open pull requests, replace the secrets that this workflow could read.",
        ),
        "Open a pull request from a fork with a second account of your own: the tests must run, and no step may have a secret. Then check that labels, comments or releases still work.",
        (
            "Do not keep the unsafe checkout and only add a label or an approval. Code can change after the approval.",
        ),
        ("cwe-829", "github-target", "github-secure-use"),
    ),
    "keep-event-text-out-of-scripts": Advice(
        "unsafe-workflow",
        (94,),
        HIGH,
        "A stranger can run commands in the workflow through a title or a comment.",
        "Pass event text to scripts as a variable",
        "Text that strangers can write, such as the title of an issue, is put into a script before it runs.",
        "A stranger could open an issue or pull request with a prepared title and so run commands with the rights and secrets of the workflow.",
        "Put the expression into env and use the variable in the script, in double quotes. Then the shell treats it as text.",
        "List every expression inside run and script. Those that begin with github.event, and names of branches, can hold any text.",
        (
            "Give the token only the rights it needs, with permissions at the top of the workflow.",
            "Replace the secrets that this workflow could read, if strangers could already start it.",
        ),
        'Open an issue or pull request in a test repository with the title: a "b" $(echo c). The log must show exactly this text.',
        (
            "Do not put the expression in quotes inside run in place of env. A quote in the text ends them.",
        ),
        ("cwe-94", "github-secure-use"),
    ),
    "remove-malicious-package": Advice(
        "known-vulnerable-dependency",
        (),
        HIGH,
        "The package was published to do harm.",
        "Remove the malicious package",
        "An advisory says that this version of a package was made or changed to do harm.",
        "It may already have copied passwords, keys and tokens from every computer that installed it.",
        "Remove the package, or go to a version that the advisory names as clean. Then replace every password, key and token that was on a computer or server that installed it.",
        "Stop installing and publishing from this lock file. List the computers and servers that installed it since it came in.",
        (
            "Start with the keys for publishing, for the cloud and for the source code.",
            "Set up affected build machines again in place of cleaning them.",
            "Look in the logs of your services for use that was not yours.",
        ),
        "Install from the new lock file on a clean machine and check that the package and version are gone. Run the tests.",
        ("Do not only raise the version. The harm happened when it was installed.",),
        ("cwe-1395",),
    ),
    "check-certificates": Advice(
        "unsafe-transport",
        (295,),
        MEDIUM,
        "Somebody must be between your server and the other side, for example in the same network.",
        "Switch the check of certificates on again",
        "The app does not check that it talks to the right server.",
        "Somebody in the network between could pretend to be the other side, read passwords and data and change the answers.",
        "Take out only the one value that switches the check off, and keep the setting around it that switches the encryption on, such as ssl or tls. If the other side uses a certificate of its own authority, give the app that certificate to trust. Then the check still works.",
        "Find out why the check was switched off. Mostly it is a certificate made by yourself or an expired one.",
        (
            "Treat passwords and tokens that were sent this way over a foreign network as known, and replace them.",
            "Look for the same setting in environment variables, Docker files and scripts.",
        ),
        "Connect to the real service: it must work. In a test, connect to a server of your own with a certificate that the app does not know: it must be refused. Also ask a database whether the connection is encrypted. In PostgreSQL, SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid() must answer true.",
        (
            "Do not take out ssl or tls as a whole, also not when the connection fails after the change. Many libraries for databases then connect without encryption and say nothing.",
            "Do not switch the check off only for some errors, such as the wrong name.",
        ),
        ("cwe-295",),
    ),
    "use-encrypted-connection": Advice(
        "unsafe-transport",
        (319,),
        MEDIUM,
        "Somebody must be able to see the traffic, for example in the same network.",
        "Use an encrypted connection",
        "Passwords, tokens or private data go over a connection that is not encrypted.",
        "Everybody who can see the traffic could read them and use them.",
        "Use https, or the encrypted form of the protocol, and let the library check the certificate.",
        "Check that the other side offers https. Then change the address.",
        (
            "Send visitors who come with http to https, and tell the browser to stay there with the header Strict-Transport-Security. Start with a short time.",
            "Treat passwords and tokens that were sent this way as known, and replace them.",
        ),
        "Use the feature with the new address: it must work. Then search the settings for http:// addresses other than localhost.",
        ("Do not switch off the check of the certificate to make https work.",),
        ("cwe-319",),
    ),
    "require-same-site-requests": Advice(
        "unsafe-cookie-or-cors",
        (352,),
        MEDIUM,
        "A signed-in person must open a page of the stranger.",
        "Refuse changes that other websites start",
        "A cookie signs people in, and nothing checks whether a change was started by your own page.",
        "If a signed-in person opens a page of a stranger, that page could change something in your app in their name.",
        "Switch on the protection of the framework, and give the session cookie SameSite. Changes must never happen with GET.",
        "List the routes that change something and use the session cookie.",
        (
            "Webhooks and programs without a browser have no such token. Leave out only those routes, and check them in their own way, such as with a signature.",
            "Pages that send forms may need to send the token along.",
        ),
        "Use every form of your app: it must work. Send the same request with the header Origin: https://other.example and the session cookie of a test user: it must be refused, and nothing may have changed.",
        (
            "Do not switch the protection off for the whole app because one route fails.",
        ),
        ("cwe-352", "owasp-csrf"),
    ),
    "protect-session-cookie": Advice(
        "unsafe-cookie-or-cors",
        (614, 1004),
        MEDIUM,
        "It needs a second mistake or a place in the network.",
        "Set HttpOnly, Secure and SameSite on the session cookie",
        "The cookie that keeps people signed in lacks marks that tell the browser to protect it.",
        "Scripts in the page or somebody in the network could copy the cookie and be signed in as that person.",
        "HttpOnly keeps it away from scripts, Secure sends it only over https, and SameSite=Lax leaves it out when other sites start a change.",
        "Check whether any script in the page reads this cookie. A session cookie should not be read there.",
        (
            "With Secure the cookie is not sent over http. Most browsers make an exception for localhost, but some libraries, such as express-session, do not. There, switch Secure off by the environment for development and tests only.",
            "Behind a proxy the framework must know that the visitor uses https. Otherwise some libraries send no cookie, and nobody can sign in.",
            "SameSite=Strict signs people out when they come from a link. Lax is right for most apps.",
        ),
        "Sign in and look at the cookie in the tools of the browser: HttpOnly, Secure and SameSite must be there. Check sign-in, sign-out and a visit through a link from another site.",
        (
            "Do not use SameSite=None unless another site of yours really needs the cookie.",
        ),
        ("cwe-614", "cwe-1004", "mdn-set-cookie"),
    ),
    "limit-redirect-targets": Advice(
        "open-redirect",
        (601,),
        MEDIUM,
        "Somebody must follow a prepared link first.",
        "Send visitors only to your own pages",
        "The address where a visitor is sent next comes from the request.",
        "A stranger could send a link that begins with your address and ends on a copy of your sign-in page that collects passwords.",
        "Work out the full address first, and go there only if it belongs to your site. Otherwise go to a fixed page. If there are only a few targets, use short names and a fixed table.",
        "List the targets that are really needed. After a sign-in these are nearly always pages of your own.",
        (
            "The same value is often used in the browser as well, for example after the sign-in. Check it there too.",
        ),
        "After the sign-in, go to /settings: it must work. Then use https://other.example, //other.example and /\\other.example: each must end on your start page. "
        + OWN_DATA,
        (
            "Do not only check that the address begins with a slash. //other.example leads to another site.",
        ),
        ("cwe-601",),
    ),
    "limit-uploads": Advice(
        "unsafe-upload",
        (434, 400),
        MEDIUM,
        "The harm depends on how the file is served or opened later.",
        "Give uploads your own name, a fixed type and a size limit",
        "The app keeps an uploaded file with the name or type that the visitor chose, or without a size limit.",
        "A stranger could place a page with a script under your address, replace files of others or fill the disk.",
        "Choose the name yourself, accept only the types you need, set a size limit, and keep the files outside the folders of the app or in a storage service. Serve them as a download or from another address.",
        "Write down which types and which size people really need.",
        (
            "The type that the browser names can be false. Look at the content too, or convert pictures once, which removes other content.",
            "Files that are already stored need the same check.",
            "SVG and HTML files can hold scripts. Do not show them under your own address.",
            "Set a limit for each person and in the proxy in front as well.",
        ),
        "Upload a normal file: it must work and get a new name. Upload one that is too large, one named page.html, and one named ../a.png: the first two must be refused, the third must not leave the folder. "
        + OWN_DATA,
        ("Do not trust the ending of the name or the type in the request alone.",),
        ("cwe-434", "cwe-400", "owasp-upload"),
    ),
    "limit-by-true-address": Advice(
        "spoofable-or-shared-client-address",
        (348, 307),
        MEDIUM,
        "It only takes away a limit. A stranger still has to guess.",
        "Count sign-in attempts by an address that visitors cannot choose",
        "The limit counts by an address that the visitor can write into the request, or that is the same for everybody.",
        "A stranger could write a new address each time and guess passwords without a limit. If all visitors share the address of the proxy, one person could lock out everybody.",
        "Tell the framework which proxy stands in front, and use the address that it then works out. For the sign-in, also count by account, because one person can have many addresses.",
        "Find out what is really in front of the app: nothing, one proxy or a hosting service. Look up which header it sets and whether it removes the one from the visitor.",
        (
            "Nobody may reach the app around the proxy, or the header can be written again.",
            "Do not leave out the sign-in for requests from the same machine. Behind a proxy there, every visitor looks like that.",
            "Count in a shared store such as Redis if the app runs more than once.",
        ),
        "On the real setup, send more wrong sign-ins than allowed, each with another X-Forwarded-For header: the limit must still stop you. Then check from a second connection that others can still sign in. "
        + OWN_DATA,
        (
            "Do not take the first address in X-Forwarded-For. The visitor writes it.",
            "Do not lock an account forever after wrong attempts. Then a stranger can lock out your customers.",
        ),
        ("cwe-348", "cwe-307"),
    ),
    "use-strong-random": Advice(
        "weak-random",
        (338,),
        MEDIUM,
        "A stranger has to work out or guess the next value.",
        "Make tokens and codes with the random numbers of the system",
        "A token, password or code comes from a random function that was not made to be secret.",
        "A stranger could work out the next values, for example the link that resets a password.",
        "Use the function for secret values, with at least 16 bytes for tokens.",
        "Find out where these values are used: sessions, invitations, reset links, codes.",
        (
            "Values that were already given out stay weak. Let open links and sessions end.",
            "Short codes with six digits need a limit on attempts and a short life.",
            "Store only a hash of tokens that open something.",
        ),
        "Make two values and check that length and characters still fit the column and the link. Go once through the whole way, for example a password reset.",
        (
            "Do not hash a weak random number or the time. The result can be worked out just as well.",
        ),
        ("cwe-338",),
    ),
    "switch-debug-off": Advice(
        "debug-in-production",
        (489,),
        MEDIUM,
        "It shows how the app works inside and helps with the next step.",
        "Switch debug mode off where real visitors are",
        "Help for developers is switched on in settings that go live.",
        "A stranger could read code, settings and paths in error pages. Some debug tools can even run code.",
        "Switch it off by default, and let only the computer of a developer switch it on.",
        "Check how the live app is started and which settings it really gets.",
        (
            "Secrets that an error page could have shown must be replaced.",
            "Errors must still reach you. Write them to a log.",
        ),
        "Start the app the way it runs live and open an address that causes an error: the page must show a short message without code, paths or settings, and the log must hold the details.",
        (
            "Do not depend on a setting that somebody has to remember. Off must be the default.",
        ),
        ("cwe-489",),
    ),
    "drop-container-rights": Advice(
        "unsafe-container",
        (250,),
        MEDIUM,
        "It needs another mistake first, and then makes it much worse.",
        "Give the container fewer rights",
        "A container or the browser in it has more rights than it needs, or a port is open to everybody.",
        "Somebody who gets into the app through another mistake could go on to the whole server. An open database port can be attacked directly.",
        "Run as a normal user, without privileged mode, without the control socket or folders of the host, and open to the outside only what visitors need.",
        "Find out which part of the app needs the right. Mostly it is one folder or one port.",
        (
            "Folders that the app writes to must belong to the new user, also in volumes that already exist.",
            "A user without root rights cannot open ports below 1024 everywhere. Use a port such as 3000 in the container.",
        ),
        "Build and start the container. Run the command id in it: it must not show uid=0. Go once through the app, with uploads and everything else that writes files.",
        (
            "Do not give all rights to a folder with chmod 777 to make an error go away.",
        ),
        ("cwe-250",),
    ),
    "keep-secret-out-of-image": Advice(
        "unsafe-container",
        (538,),
        MEDIUM,
        "Somebody must be able to load the image.",
        "Keep secrets out of the container image",
        "A password, key or settings file is stored inside the image.",
        "Everybody who can load the image could read it, also if a later step deletes the file.",
        "Give secrets for the build with a secret mount, and secrets for the running app at the start. Keep files such as .env out with .dockerignore.",
        "Find out whether the secret is needed to build, to run, or not at all.",
        (
            "Replace the secret at its service. It stays in every image already built.",
            "Delete the old images from the registry.",
        ),
        "Build the image. docker history --no-trunc IMAGE must not show the value or a build argument with it, and the file must not be in the image. Then check that the app starts.",
        (
            "Do not delete the file in a later step. The earlier layer still holds it.",
            "Do not print the value while you test.",
        ),
        ("cwe-538",),
    ),
    "keep-private-data-out-of-logs": Advice(
        "private-data-exposed",
        (532,),
        MEDIUM,
        "Somebody must be able to read the logs.",
        "Keep passwords, tokens and private data out of logs",
        "The app writes passwords, tokens or whole records of people into its log.",
        "Everybody who can read the log, also at a logging service, could sign in as those people or read their data.",
        "Log the ID and what happened, not the whole object. Let the logger leave out known private fields as a second net.",
        "Find out where the logs go and who can read them.",
        (
            "Delete or shorten the old logs, also copies at other services.",
            "Replace tokens and passwords that were logged.",
        ),
        "Go once through sign-in, sign-up and an error. Then search the log for the test password, the test token and the email address: nothing may be found.",
        ("Do not switch the log off. You need it to notice attacks.",),
        ("cwe-532",),
    ),
    "update-package": Advice(
        "known-vulnerable-dependency",
        (1395,),
        MEDIUM,
        "Nobody checked whether your app uses the weak part.",
        "Update a package with a published advisory",
        "The app uses a version of a package in which a weakness was found and published.",
        "Because the weakness is public, strangers know where to look. Whether your app is open to it depends on how it uses the package.",
        "Go to the lowest repaired version, which the note at each place names. If another package brings it in, update that one first.",
        "Read the advisory and check whether your app uses the part it describes. If it does, do this before other updates.",
        (
            "A new main version can change how the package works. Read its notes and make that a step of its own.",
            "Packages that belong together, such as Flask and Werkzeug or hono and @hono/node-server, move in one step, even if the installer does not complain. The note at a place names them. If the installer says that the versions do not fit together, raise the other package it names as well.",
            "Commit the lock file, and let the server install exactly from it.",
        ),
        "Install from the lock file and start the app itself, because the tests can pass while it does not start. Run the tests and go once through the main features. Only then go on, and scan again.",
        (
            "Do not update everything at once. If something breaks, nobody knows why.",
            "Do not force a version that a parent package does not allow without testing that part.",
        ),
        ("cwe-1395",),
    ),
    "hide-error-details": Advice(
        "debug-in-production",
        (209,),
        LOW,
        "It tells a stranger how the app works inside, but opens nothing by itself.",
        "Show visitors a short error message",
        "The app sends the details of an error to the visitor.",
        "A stranger could learn paths, versions, table names and sometimes private values.",
        "Write the details to the log and send a fixed text with the right status.",
        "Find the places where the text of an error goes into an answer.",
        (
            "Messages that help people, such as a missing field, may stay. Write them yourself.",
        ),
        "Cause an error in a test: the answer must hold only the fixed text, and the log must hold the details.",
        ("Do not swallow the error. It must be in the log.",),
        ("cwe-209",),
    ),
    "limit-workflow-rights": Advice(
        "unsafe-workflow",
        (829,),
        LOW,
        "It opens nothing by itself. It makes another mistake in the workflow worse.",
        "Give the workflow only the rights it needs",
        "The token of the workflow may change everything in the repository, although the work needs less.",
        "Somebody who gets a step under control, for example through a changed action, could change the code or publish a release.",
        "Give read rights to the whole workflow, and single write rights only to the job that needs them.",
        "Go through the jobs and write down which one changes something: a label, a comment, a release.",
        (
            "Set the default for the whole repository to read rights too, in its settings for Actions.",
        ),
        "Run every job once. A job that lacks a right stops with a clear message. Add exactly that right.",
        ("Do not go back to all rights because one job stops.",),
        ("cwe-250", "github-secure-use"),
    ),
    "pin-actions": Advice(
        "unsafe-workflow",
        (829,),
        LOW,
        "The owner of the action, or somebody who takes over the account, must change it first.",
        "Tie foreign actions to one exact version",
        "The workflow runs an action of somebody else from a branch, so its code can change at any time.",
        "Somebody who can write to that branch could run commands in your workflow and read the secrets it uses.",
        "Name the full commit of the action. Then the code stays the same until you change it.",
        "List the actions that do not come from yourself or from GitHub, and look whether each is still needed.",
        (
            "Let a tool such as Dependabot suggest new versions, and read the changes first.",
        ),
        "Run the workflow once: the log shows the commit of the action, and everything must work as before.",
        (
            "Do not copy a commit from a stranger's comment. Take it from the releases of the action.",
        ),
        ("cwe-829", "github-secure-use"),
    ),
    "forbid-foreign-frames": Advice(
        "missing-frame-or-content-rule",
        (1021,),
        LOW,
        "It needs a visitor who is led to click. This is hardening.",
        "Forbid other sites to show your app in a frame",
        "No rule was seen that stops other websites from showing your app inside their page.",
        "A stranger could lay your app invisibly over another page, so that a signed-in person clicks a button in your app without knowing.",
        "Send Content-Security-Policy with frame-ancestors 'self', and X-Frame-Options for old browsers.",
        "Check whether another site has to show your app in a frame. Then name exactly that site. Also check whether your hosting service already sends the header, which the code does not show.",
        ("Set it once for all pages, not page by page.",),
        "Open the app and look at the headers of the answer: the rule must be there, also on the sign-in page. Check that the app looks and works as before.",
        (
            "Do not add a full content security policy in the same step. It can block your own scripts and needs its own test.",
        ),
        ("cwe-1021", "mdn-frame-ancestors"),
    ),
}

# When a place with a question may stay as it is, after "only if".
# Pairs, because scripts/audit.py takes a text behind the word token and a colon for a
# secret.
STAYS = dict(
    (
        (
            "stop-running-input-as-command",
            "every value that reaches the command comes from a fixed list in the code. A tool that exists to run commands may stay if a check on the server lets in only people who may run commands on this machine anyway",
        ),
        (
            "stop-running-input-as-code",
            "every value that reaches this place comes from a fixed list in the code. A tool that exists to run code may stay if a check on the server lets in only people who may run code on this machine anyway",
        ),
        (
            "keep-input-out-of-templates",
            "nothing from outside becomes part of the template text, or a check on the server lets only people write templates who may run code on this machine anyway",
        ),
        (
            "use-query-parameters",
            "every part from outside is a value in a placeholder, a number or a name from a fixed list. A tool that exists to run whole commands may stay if a check on the server lets in only people who may read and change the whole database anyway",
        ),
        (
            "allow-only-plain-values-in-filters",
            "the code refuses everything but plain text and numbers before the query, so that no operator gets through",
        ),
        (
            "keep-paths-in-their-folder",
            "the code checks that the full path stays inside one folder, and everybody who gets here may read every file in it and, if this place writes, replace each of them. A tool that exists to open any file may stay if a check on the server lets in only people who may read and change all files of this machine anyway",
        ),
        (
            "limit-addresses-the-server-calls",
            "the code compares the host with a fixed list, or it refuses every address that is not public and connects to exactly the address it checked. That visitors are meant to choose the address is the reason for this check and does not replace it. If only the people who run this server choose it, a check on the server must make sure of that",
        ),
        (
            "show-input-as-text",
            "the value is escaped or cleaned right before it goes into the page, or the browser gets the answer as plain text or JSON and not as a page. Markup by your own staff may stay if a check on the server lets in only people who may change the pages anyway",
        ),
        (
            "replace-unsafe-loader",
            "your own program alone writes this data, and nobody else can change it on its way or where it is stored",
        ),
        (
            "close-xml-parser",
            "the parser loads nothing from other places, or only your own program writes this XML and nobody else can change it",
        ),
        (
            "check-sign-in",
            "every visitor may really do this without an account and see everything that it sends, or if the sign-in is checked in another place that every request passes",
        ),
        (
            "check-role",
            "everybody who is signed in may really do this, also somebody who signed up a minute ago, or if the role is checked on the server in another place that every request passes. A page for administrators is meant to exist, but it needs this check",
        ),
        (
            "tie-record-to-user",
            "everybody who is signed in may really see or change every one of these records with all their fields, also somebody who signed up a minute ago, or if the owner is checked in another place on the way, such as a rule of the database",
        ),
        (
            "verify-token",
            "the signature, the end date, the issuer and the audience are checked before anything believes the token, or if nothing is decided by what it says. That it comes from your own page is not enough, because a visitor can write one",
        ),
        (
            "verify-webhook",
            "something checks the signature of every message before this code, and nobody can reach the app around it. That the address is hard to guess is not enough",
        ),
        (
            "remove-secret-from-code",
            "the value opens nothing: a sample that no service accepts, or a key that is made to be public and is limited at the service. A file with real secrets may stay on your computer if it was never committed, shared or built into something. A fixed text in place of a missing setting must go, also if the setting is always there today",
        ),
        (
            "keep-secret-on-server",
            "the key is made for the browser and the service limits what it can do, or if it is the visitor's own key and nobody else gets it",
        ),
        (
            "close-database-rules",
            "strangers may really read or change everything that this opens, with every column or field, or if they cannot reach it with the public key, or if the function checks the caller itself. For a form that everybody may fill in, the rule may only allow adding, and the server must set the owner and every protected field",
        ),
        (
            "close-cross-origin",
            "this permission goes to nobody but addresses from a fixed list, or if no sign-in works here through the browser and every answer is meant for everybody",
        ),
        (
            "set-price-on-server",
            "the server compares the value with its own before anybody pays or relies on it. An amount that people choose freely, such as a donation, may stay if the server refuses numbers below the smallest one you accept",
        ),
        (
            "name-allowed-fields",
            "the server refuses or overwrites every field that this person may not set. If administrators change roles, plans or owners here, the place may stay only with a check on the server that lets nobody else in",
        ),
        (
            "return-only-public-fields",
            "everybody who can get this answer may see every field in it",
        ),
        (
            "do-not-run-foreign-code",
            "nothing from the pull request runs in a job that has a secret or may write, and every such job runs on a machine that is thrown away after it, as those of GitHub are. A machine of your own that stays needs more, also without secrets and with read rights only, because code of strangers can change it for later jobs: there, only people whom you trust with this machine may be able to start the job, or a person with rights in the project reads exactly this version of the code before every run",
        ),
        (
            "keep-event-text-out-of-scripts",
            "nobody can write the text but people who may change this workflow anyway",
        ),
        (
            "remove-malicious-package",
            "the advisory does not name this package and version. Check that in the advisory itself",
        ),
        (
            "check-certificates",
            "another check makes sure that it is the right server, such as a fixed certificate, or if the connection never leaves the computer, or if this code never runs for real",
        ),
        (
            "use-encrypted-connection",
            "the connection never leaves the computer, or if it switches to encryption before anything is sent and stops when that fails",
        ),
        (
            "require-same-site-requests",
            "nobody signs in here with a cookie, or if another check refuses requests of other sites before anything is changed",
        ),
        (
            "protect-session-cookie",
            "the cookie signs nobody in and holds nothing private, or if another place sets the missing marks on the live server",
        ),
        (
            "limit-redirect-targets",
            "the code compares the target with your own address or with a fixed list, such as the addresses that a client registered, before it sends anybody there",
        ),
        (
            "limit-uploads",
            "large files are refused before they are read, the code checks the type and makes the name itself, and no visitor can open the file as a page of your app",
        ),
        (
            "limit-by-true-address",
            "the app counts every visitor by an address of their own that they cannot write. If it reads a header, the proxy in front must always replace this header, and nobody may reach the app around the proxy. If it counts by the address of the connection, there must be no proxy in front, or the framework must be told which proxy to believe. That the proxy sends the right header does not help an app that does not read it",
        ),
        (
            "use-strong-random",
            "nothing relies on this value being hard to guess: no sign-in, invitation, link, code or file",
        ),
        (
            "switch-debug-off",
            "the live server never runs this, and a missing setting there cannot switch it on",
        ),
        (
            "drop-container-rights",
            "the service cannot work without this right, nothing else runs on the machine, and strangers can neither reach the service nor send it something to open, such as a page or a file, or if the file is only used on the computer of a developer. For the user, it may stay if the start script changes to one without rights before the app starts",
        ),
        (
            "keep-secret-out-of-image",
            "no real secret is ever written here, also not when the image is built",
        ),
        (
            "keep-private-data-out-of-logs",
            "the value can never hold a password, a key, a token or data of a person. That only few people read the log is not enough",
        ),
        (
            "update-package",
            "the weakness is not in it: a patch of your own repairs everything that the advisories name, or they do not name this version, or nothing that you build contains it. That your app does not use the weak part is a reason to do it later, not to leave it out",
        ),
        (
            "hide-error-details",
            "visitors only ever get words that you wrote for them, or if the live server never runs this",
        ),
        (
            "limit-workflow-rights",
            "every job in the file needs every one of these rights",
        ),
        (
            "pin-actions",
            "the action belongs to your own project. Trust in others is not enough, because somebody can take over their account",
        ),
        (
            "forbid-foreign-frames",
            "the hosting service or the app already sends the header, or if no page shows anything personal or has a button that changes something for a signed-in person",
        ),
    )
)


def answer(name):
    """What to do first at the places of one cause that have a question."""
    service = [SERVICE] if name == "check-sign-in" else []
    return " ".join((FIRST, *service, ANSWER.format(STAYS[name])))
