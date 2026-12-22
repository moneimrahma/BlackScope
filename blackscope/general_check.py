"""Run an open source scanner that the user installed. Not written yet."""


def arguments(add):
    """Add the options of this part to the check command."""


def run(directory, workspace, *, scanner=None, rules=None, progress=None):
    return {"status": "not-installed", "findings": 0, "sarif": None}


def text(result):
    return ["General weaknesses were not checked."]
