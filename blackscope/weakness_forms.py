"""Read the fields that Django serializers and forms take from a visitor or give back.

class UserSerializer(ModelSerializer): Meta: model = User, fields = "__all__" lets a
visitor set is_staff and returns the password hash. What such a class is used for decides
whether that matters, so weakness_fields says which calls and views use it.
"""

from . import weakness_models
from .weakness import CHECK, FOUND
from .weakness_meaning import In, Kept
from .weakness_models import OWNER, ROLE, SECRET, STATE, words

OPEN = "A serializer or form lets a visitor set fields that only the server should set"
SHOWS = "A serializer returns private fields of a stored record"
OPEN_QUESTION = (
    "Can a visitor who is no administrator send these fields through this class?"
)
SHOWS_QUESTION = (
    "Is this class used for an answer, or only to read what a visitor sent?"
)
READS = (
    "ListAPIView",
    "RetrieveAPIView",
    "ListCreateAPIView",
    "ModelViewSet",
    "ListModelMixin",
)
READS += (
    "RetrieveUpdateAPIView",
    "RetrieveDestroyAPIView",
    "RetrieveUpdateDestroyAPIView",
)
READS += ("ReadOnlyModelViewSet", "RetrieveModelMixin")
WRITES = (
    "CreateAPIView",
    "UpdateAPIView",
    "ListCreateAPIView",
    "ModelViewSet",
    "CreateView",
)
WRITES += ("RetrieveUpdateAPIView", "RetrieveUpdateDestroyAPIView", "UpdateView")
WRITES += ("CreateModelMixin", "UpdateModelMixin")
KEEPERS = ("perform_create", "form_valid", "create", "validate")


def texts(value):
    """The fixed texts of a list or a tuple of an expression."""
    if value and value[0] in ("list", "any"):
        return [v[1] for v in value[1] if v and v[0] == "lit" and isinstance(v[1], str)]
    return []


def switched_on(value, name):
    """Whether a call or an object of options says name=True."""
    if value and value[0] == "call":
        return any(k == name and v == ("lit", True) for k, v in value[3])
    if value and value[0] == "obj":
        return any(k == name and v == ("lit", True) for k, v in value[1])
    return False


class Forms:
    def __init__(self, judge):
        self.judge = judge
        self.written, self.shown = (
            {},
            set(),
        )  # {(file, class): contexts}, {(file, class)}

    def used(self, call, cls, context):
        """UserSerializer(data=request.data), UserForm(request.POST), UserSerializer(user)"""
        key = cls.file, cls.kind.name
        given = [call.named.get("data"), *call.args[:2]]
        if any(isinstance(v, In) for v in given):
            self.written.setdefault(key, []).append(context)

    def finish(self, context):
        found = []
        for path, values in self.judge.values.items():
            for kind in values.classes.values():
                self.judge.share(path, self.view, path, kind, context)
                meta = kind.fields.get("Meta")
                if hasattr(meta, "fields") and "model" in meta.fields:
                    found.append((path, kind, meta))
        for path, kind, meta in found:
            self.judge.share(path, self.judge_class, path, kind, meta, context)

    def view(self, path, kind, context):
        """A generic view with serializer_class or form_class."""
        reader = self.judge.reader
        name = kind.fields.get("serializer_class") or kind.fields.get("form_class")
        if not name or name[0] != "name":
            return
        cls = reader.class_named(name[1], path)
        if cls is None or not hasattr(cls, "kind"):
            return
        key = cls.file, cls.kind.name
        bases = [b.rpartition(".")[2] for b in kind.bases]
        admin, signed = self.judge.permitted(kind, path)
        keeps = any(m in kind.methods for m in KEEPERS)
        if any(b in READS for b in bases):
            self.shown.add(key)
        if any(b in WRITES for b in bases):
            around = context(
                admin=admin, signed=signed, handler=True, framework="django"
            )
            around.checked = keeps
            self.written.setdefault(key, []).append(around)

    def judge_class(self, path, kind, meta, context):
        name = meta.fields["model"]
        names = []
        while name and name[0] == "attr":
            names.append(name[2])
            name = name[1]
        if not name or name[0] != "name":
            return  # get_user_model() and the like
        model = self.judge.reader.named(path, ".".join([name[1], *reversed(names)]))
        if not isinstance(model, Kept):
            return
        model = model.model
        names = self.names(kind, meta, model)
        if names is None:
            return
        line = meta.lines.get("fields") or meta.lines.get("exclude") or meta.line
        extra = dict(p for p in (meta.fields.get("extra_kwargs") or (0, ()))[1] if p[0])
        fixed = set(texts(meta.fields.get("read_only_fields")))
        key = path, kind.name
        form = any(b.endswith("Form") for b in kind.bases)
        secret, roles, owners = [], [], []
        for name in names:
            entry = model.find(name)
            why = entry.protected if entry else None
            own = kind.fields.get(name)
            if why is None or own and not own[0] == "call":
                continue
            if why == SECRET and not form:
                hidden = switched_on(own, "write_only") or switched_on(
                    extra.get(name), "write_only"
                )
                if not hidden and self.judge.never_shown(name):
                    secret.append(name)
            elif why in (ROLE, STATE, OWNER) and words(name) != "status":
                closed = name in fixed or switched_on(own, "read_only")
                if not closed and not switched_on(extra.get(name), "read_only"):
                    (owners if why == OWNER else roles).append(name)
        if secret and "to_representation" not in kind.methods:
            sure = key in self.shown
            self.add(
                "private-data-exposed",
                key,
                line,
                sure,
                SHOWS,
                SHOWS_QUESTION,
                model,
                secret,
                200,
                context(),
            )
        contexts = self.written.get(key, [])
        if not contexts or all(c.admin for c in contexts):
            return
        around = next(c for c in contexts if not c.admin)
        if roles and weakness_models.person(model):
            sure = (
                any(model.find(n).protected == ROLE for n in roles)
                and "create" not in kind.methods
            )
            self.add(
                "client-decides",
                key,
                line,
                sure,
                OPEN,
                OPEN_QUESTION,
                model,
                roles,
                915,
                around,
            )
        elif (
            (roles or owners)
            and not around.checked
            and "create" not in kind.methods
            and not form
        ):
            self.add(
                "client-decides",
                key,
                line,
                False,
                OPEN,
                OPEN_QUESTION,
                model,
                roles + owners,
                915,
                around,
            )

    @staticmethod
    def names(kind, meta, model):
        """The fields of the model that the class passes on, or None."""
        chosen = meta.fields.get("fields")
        if chosen == ("lit", "__all__"):
            return list(model.fields)
        if chosen:
            return texts(chosen)
        if left := meta.fields.get("exclude"):
            return [n for n in model.fields if n not in texts(left)]
        return None

    def add(self, rule, key, line, sure, what, question, model, names, cwe, context):
        self.judge.add(
            rule,
            key[0],
            line,
            FOUND if sure else CHECK,
            what,
            "django.serializer",
            context.but(framework="django", steps=()),
            question=None if sure else question,
            subject=f"{model.name}: {', '.join(sorted(names)[:4])}",
            cwe=cwe,
        )
