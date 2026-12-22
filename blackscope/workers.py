"""Spread work on many files over several processes, and give the results back in order.

The processes are copies of this one, made with fork. They open no file and contact
nothing: they get content through a pipe and send plain data back. They end with
BlackScope in every case, also after kill -9, and hold nothing that needs cleaning up.
"""

import io
import os
import pickle
import selectors
import signal
import threading
from collections import deque

from . import stopping
from .policy import require

MOST = 64
USUAL = 8
# Free memory for each process, so that a small computer gets fewer of them.
MEMORY = 512 * 1024 * 1024
AHEAD = 200
SIZE = 8
CHUNK = 1024 * 1024
PLAIN = {
    "array": {"array", "_array_reconstructor"},
    "builtins": {"set", "frozenset", "bytearray", "complex", "range", "slice"},
    "collections": {"OrderedDict", "Counter", "deque"},
}


SETTINGS = f"{__package__}.crypto_settings"


class Lost(Exception):
    """The process that had this work ended before it was done."""


class _Reader(pickle.Unpickler):
    """Accepts data only: classes of BlackScope and plain containers, no functions."""

    def find_class(self, module, name):
        if name in PLAIN.get(module, ()):
            return super().find_class(module, name)
        own = module.partition(".")[0] == __package__
        if own and name.isidentifier() and not name.startswith("__"):
            found = super().find_class(module, name)
            # Settings are read with tables that name the functions for their values.
            chosen = isinstance(found, type) or module.startswith(SETTINGS)
            # What a module only imported, such as a class that starts programs, is not
            # its own.
            if chosen and getattr(found, "__module__", None) == module:
                return found
        raise pickle.UnpicklingError("Not plain data")


def plain(data):
    return _Reader(io.BytesIO(data)).load()


def _opened(answer):
    try:
        return plain(answer) if answer else (False, None)
    except Exception:
        return False, None


def usual():
    """How many processes to use if nobody says so."""
    count = len(os.sched_getaffinity(0))
    try:
        with open("/proc/meminfo", "rb") as stream:
            free = next(line for line in stream if line.startswith(b"MemAvailable"))
        count = min(count, int(free.split()[1]) * 1024 // MEMORY)
    except (OSError, StopIteration, ValueError, IndexError):
        count = min(count, 2)
    return max(1, min(count, USUAL))


def number(text):
    """The value of --jobs."""
    if text is None:
        return usual()
    accepted = text.isascii() and text.isdigit() and 1 <= int(text[:9]) <= MOST
    require(accepted, "The number of processes is not accepted")
    return int(text)


def _write(fd, data):
    view = memoryview(len(data).to_bytes(SIZE) + data)
    while view:
        view = view[os.write(fd, view) :]


def _read(fd, size):
    parts = bytearray()
    while len(parts) < size:
        data = os.read(fd, min(size - len(parts), CHUNK))
        if not data:
            raise EOFError
        parts += data
    return bytes(parts)


def _answer(work, item):
    """The result of one item as bytes. What cannot be sent is an error like others."""
    try:
        return pickle.dumps((True, work(*item)), pickle.HIGHEST_PROTOCOL)
    except Exception:
        return pickle.dumps((False, None))


def _serve(work, tasks, results, lifeline):
    """The whole life of one process."""

    def watch():
        os.read(lifeline, 1)
        os._exit(1)

    # Only BlackScope itself reacts to Ctrl-C. It then ends these processes.
    for name in (signal.SIGINT, signal.SIGHUP):
        signal.signal(name, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    stopping.forget()
    kept = {tasks, results, lifeline}
    for name in os.listdir("/proc/self/fd"):
        if int(name) not in kept:
            try:
                os.close(int(name))
            except OSError:
                continue
    threading.Thread(target=watch, daemon=True).start()
    while True:
        batch = pickle.loads(_read(tasks, int.from_bytes(_read(tasks, SIZE))))  # noqa: S301
        _write(results, pickle.dumps([_answer(work, item) for item in batch]))


class _Worker:
    def __init__(self, work, lifeline):
        self.batch, self.held = None, bytearray()
        theirs = []
        self.tasks = self.results = None
        try:
            end, self.tasks = os.pipe()
            theirs.append(end)
            self.results, end = os.pipe()
            theirs.append(end)
            self.pid = os.fork()
        except BaseException:
            for fd in (*theirs, self.tasks, self.results):
                if fd is not None:
                    os.close(fd)
            raise
        if not self.pid:
            try:
                _serve(work, *theirs, lifeline)
            finally:
                os._exit(1)
        for fd in theirs:
            os.close(fd)

    def send(self, index, batch):
        self.batch = index, batch
        try:
            _write(self.tasks, pickle.dumps(batch, pickle.HIGHEST_PROTOCOL))
        except BrokenPipeError:
            return  # Reading its results then says that it is gone.

    def receive(self):
        """Return the finished batch, or None if more is to come. Lost if it ended."""
        data = os.read(self.results, CHUNK)
        if not data:
            raise Lost
        self.held += data
        if len(self.held) < SIZE:
            return None
        size = int.from_bytes(self.held[:SIZE])
        if len(self.held) < SIZE + size:
            return None
        answers = plain(bytes(self.held[SIZE:]))
        self.held.clear()
        (index, _), self.batch = self.batch, None
        return index, answers

    def end(self):
        os.close(self.tasks)
        os.close(self.results)
        os.kill(self.pid, signal.SIGKILL)
        os.waitpid(self.pid, 0)


class Crew:
    """Processes that are started when there is work for them, up to a number."""

    def __init__(self, work, count):
        self.work, self.count = work, count
        self.workers, self.pipe = [], ()
        self.ready = selectors.DefaultSelector()

    def __enter__(self):
        self.pipe = os.pipe()
        return self

    def __exit__(self, *_):
        with stopping.held():
            for worker in list(self.workers):
                self._drop(worker)
            for fd in self.pipe:
                os.close(fd)
            self.ready.close()

    def _drop(self, worker):
        self.workers.remove(worker)
        self.ready.unregister(worker.results)
        worker.end()

    def _idle(self):
        for worker in self.workers:
            if worker.batch is None:
                return worker
        if len(self.workers) >= self.count:
            return None
        with stopping.held():
            try:
                worker = _Worker(self.work, self.pipe[0])
            except OSError:
                self.count = len(self.workers)
                if not self.workers:
                    raise
                return None
            self.workers.append(worker)
            self.ready.register(worker.results, selectors.EVENT_READ, worker)
        return worker

    def _lost(self, worker, again, done):
        """Try the items of a lost batch one by one, so that only one of them is lost."""
        index, batch = worker.batch
        with stopping.held():
            self._drop(worker)
        if len(batch) == 1:
            done[index] = [None]
        else:
            again.append((index, deque(batch), []))

    def results(self, batches):
        """Yield (item, result) in order. A result is None if the work failed.

        batches yields lists of argument tuples. They are read while there is room.
        """
        source, more = enumerate(batches), True
        sent, done, again, following = {}, {}, deque(), 0
        while True:
            stopping.check()
            while following in done:
                batch, answers = sent.pop(following), done.pop(following)
                following += 1
                for item, answer in zip(batch, answers, strict=True):
                    ok, value = _opened(answer)
                    yield item, value if ok else None
            if again:
                self._one_by_one(*again.popleft(), done)
                continue
            busy = [worker for worker in self.workers if worker.batch]
            if more and len(sent) < AHEAD and (worker := self._idle()):
                index, batch = next(source, (None, None))
                more = batch is not None
                if more:
                    sent[index] = batch
                    worker.send(index, batch)
                    self._collect(0, again, done)
                continue
            if not busy:
                return
            self._collect(1, again, done)

    def _collect(self, seconds, again, done):
        for key, _ in self.ready.select(seconds):
            worker = key.data
            if worker.batch is None:
                with stopping.held():
                    self._drop(worker)
                continue
            try:
                finished = worker.receive()
            except Lost:
                self._lost(worker, again, done)
                continue
            if finished:
                done[finished[0]] = finished[1]

    def _one_by_one(self, index, batch, answers, done):
        while batch:
            with stopping.held():
                worker = _Worker(self.work, self.pipe[0])
            try:
                worker.send(index, [batch.popleft()])
                while (finished := worker.receive()) is None:
                    stopping.check()
                answers += finished[1]
            except Lost:
                answers.append(None)
            finally:
                with stopping.held():
                    worker.end()
        done[index] = answers
