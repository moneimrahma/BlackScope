"""Work out a condition of and, or, not and brackets, whatever language it is from."""

MAX_DEPTH = 40


class Condition:
    """tokens are texts. judge gets the tokens of one part without and, or, not.

    either and both join two answers, and unknown is the answer for what is not read.
    judge(tokens, negated) may return unknown.
    """

    def __init__(self, tokens, judge, either, both, unknown, words=("&&", "||", "!")):
        self.tokens, self.judge, self.unknown = tokens, judge, unknown
        self.either, self.both = either, both
        self.also, self.other, self.negation = words
        self.match, opened = {}, []
        for index, word in enumerate(tokens):
            if word in "([{" and word:
                opened.append(index)
            elif word in ")]}" and word and opened:
                self.match[opened.pop()] = index

    def answer(self):
        return self._part(0, len(self.tokens), 0)

    def _split(self, start, end, word):
        parts, first, index = [], start, start
        while index < end:
            if index in self.match:
                index = self.match[index]
            elif self.tokens[index] == word:
                parts.append((first, index))
                first = index + 1
            index += 1
        return [*parts, (first, end)]

    def _part(self, start, end, depth):
        if start >= end or depth > MAX_DEPTH:
            return self.unknown
        for word, join in ((self.other, self.either), (self.also, self.both)):
            parts = self._split(start, end, word)
            if len(parts) > 1:
                result = self._part(*parts[0], depth + 1)
                for part in parts[1:]:
                    result = join(result, self._part(*part, depth + 1))
                return result
        if self.tokens[start] == "(" and self.match.get(start) == end - 1:
            return self._part(start + 1, end - 1, depth + 1)
        negated = False
        while start < end and self.tokens[start] == self.negation:
            negated, start = not negated, start + 1
        while (
            end - start > 2
            and self.tokens[start] == "("
            and self.match.get(start) == end - 1
        ):
            if not negated:
                return self._part(start + 1, end - 1, depth + 1)
            start, end = start + 1, end - 1
        inside = self.tokens[start:end]
        if negated and (self.also in inside or self.other in inside):
            return self.unknown
        return self.judge(inside, negated)
