"""Source rewriting behind Chrome's `replMode`, the way a console evaluates what is typed into it.

V8 has a REPL mode: `let`, `const` and `class` can be declared again, and `await` works at the top
level. JavaScriptCore has neither, so the bridge rewrites the source instead. That needs to know
where a top-level statement starts, which takes a scanner but not a parser: strings, templates,
comments and regular expressions are skipped, and brackets are counted.

The scanner can misjudge (a `/` it takes for a division, a line break that does not end a
statement), so a caller must have the device parse a rewritten source before running it.

Nothing here talks to a device: the caller passes in how to ask it whether a source parses.
"""

import re
from collections.abc import Awaitable
from typing import Callable

# How many places the last statement of console input may start at are tried, from the end.
LAST_STATEMENT_CANDIDATES = 4

_WORD = re.compile(r"[\w$]+")
_DECLARATION = re.compile(
    r"(?P<variable>let|const|var)(?![\w$])"
    r"|class(?![\w$])\s*(?P<class>[\w$]+)"
    r"|(?:async\s+)?function(?![\w$])\s*\*?\s*(?P<function>[\w$]+)"
)
# `let name` with nothing assigned to it.
_BARE_NAME = re.compile(r"\s+([\w$]+)[ \t]*(?=[;\n]|$)")
# A `/` after one of these (or at the very start) opens a regular expression, not a division.
_BEFORE_A_REGEX = "(,=:[!&|?{};+-*%<>~^"


def _skip_quoted(source: str, start: int) -> int:
    quote = source[start]
    end = start + 1
    while end < len(source) and source[end] != quote:
        end += 2 if source[end] == "\\" else 1
    return min(end + 1, len(source))


def _skip_template(source: str, start: int) -> int:
    end = start + 1
    while end < len(source) and source[end] != "`":
        if source[end] == "\\":
            end += 2
        elif source.startswith("${", end):
            depth = 1
            end += 2
            while end < len(source) and depth:
                char = source[end]
                if char in "'\"":
                    end = _skip_quoted(source, end)
                elif char == "`":
                    end = _skip_template(source, end)
                else:
                    depth += (char == "{") - (char == "}")
                    end += 1
        else:
            end += 1
    return min(end + 1, len(source))


def _skip_regex(source: str, start: int) -> int:
    end = start + 1
    in_class = False
    while end < len(source) and source[end] != "\n" and (in_class or source[end] != "/"):
        if source[end] == "\\":
            end += 1
        elif source[end] in "[]":
            in_class = source[end] == "["
        end += 1
    return min(end + 1, len(source))


def rewrite_declarations(source: str, in_async: bool) -> tuple[str, list[int], set[int]]:
    """Turn the top-level declarations of console input into ones that can be made again.

    As a program (`in_async` false) `let` and `const` become `var`, and `class A {}` becomes
    `var A = class A {};`: a `var` can be declared any number of times.

    Inside the async function that top-level `await` is wrapped in (`in_async` true) a declaration
    would be local to that function, so each becomes an assignment to an undeclared name, which
    creates a global: `const a = 1` is `0, a = 1`, and a class or function is assigned to its name.

    Returns the rewritten source, the offsets in it where a top-level statement may start, and
    those of them where a rewritten variable declaration starts.
    """
    out: list[str] = []
    length = 0
    boundaries = [0]
    declarations: set[int] = set()
    depth = 0
    statement_start = True
    previous = ""
    closing = False  # a rewritten class or function still needs a `;` after its closing brace

    def emit(text: str) -> None:
        nonlocal length
        out.append(text)
        length += len(text)

    position = 0
    while position < len(source):
        char = source[position]
        if char in " \t\r\n":
            emit(char)
            position += 1
            if char == "\n" and depth == 0:
                statement_start = True
                boundaries.append(length)
            continue
        if source.startswith("//", position):
            end = source.find("\n", position)
            end = len(source) if end < 0 else end
            emit(source[position:end])
            position = end
            continue
        if source.startswith("/*", position):
            end = source.find("*/", position + 2)
            end = len(source) if end < 0 else end + 2
            emit(source[position:end])
            position = end
            continue
        suffix = ""
        if char in "'\"":
            end = _skip_quoted(source, position)
        elif char == "`":
            end = _skip_template(source, position)
        elif char == "/" and (not previous or previous in _BEFORE_A_REGEX):
            end = _skip_regex(source, position)
        elif word := _WORD.match(source, position):
            declaration = _DECLARATION.match(source, position) if statement_start and depth == 0 else None
            if declaration is not None:
                statement_start = False
                if declaration["variable"]:
                    if not in_async:
                        if declaration["variable"] != "var":
                            emit("var")
                            position = declaration.end()
                        continue
                    declarations.add(length)
                    # shortcut: `let a, b = 1` reads the undeclared `a` and throws; only a single
                    # bare name is handled. Split declarators at top-level commas if it matters.
                    bare = _BARE_NAME.match(source, declaration.end())
                    emit(f"{bare[1]} = undefined" if bare else "0,")
                    position = bare.end() if bare else declaration.end()
                    continue
                if declaration["class"]:
                    emit(f"{declaration['class']} = " if in_async else f"var {declaration['class']} = ")
                    closing = True
                elif in_async:
                    emit(f"{declaration['function']} = ")
                    closing = True
                continue  # the keyword itself is emitted as an ordinary word
            end = word.end()
        else:
            end = position + 1
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
                if char == "}" and depth == 0 and closing:
                    closing = False
                    suffix = ";"
        emit(source[position:end] + suffix)
        previous = source[end - 1]
        statement_start = depth == 0 and char in ";}"
        if char == ";" and depth == 0:
            boundaries.append(length)
        position = end
    return "".join(out), boundaries, declarations


async def rewrite_console_input(source: str, parses: Callable[[str], Awaitable[bool]]) -> tuple[str, bool]:
    """Give console input the two things V8's REPL mode adds.

    A `let`, `const` or `class` can be declared again, and `await` works at the top level;
    JavaScriptCore refuses both. `parses` asks the device whether a source parses
    (`Runtime.parse`): every rewritten source is put to it first, and one that does not parse is
    not used.

    Returns the source to evaluate, and whether it evaluates to a promise to await for the result.
    """
    if await parses(source):
        rewritten = rewrite_declarations(source, False)[0]
        return (rewritten if rewritten != source and await parses(rewritten) else source), False
    # Not a program. With a top-level `await` it is the body of an async function - whose
    # last statement, if that is an expression, is what the console shows.
    if "await" not in source:
        return source, False
    body, boundaries, declarations = rewrite_declarations(source, True)
    if not await parses(f"(async () => {{{body}\n}})"):
        body, boundaries, declarations = source, [0], set[int]()
        if not await parses(f"(async () => {{{body}\n}})"):
            return source, False  # a syntax error of its own; the device words it best
    wrapped = f"(async () => {{{body}\n}})()"
    for boundary in reversed(boundaries[-LAST_STATEMENT_CANDIDATES:]):
        head = body[:boundary]
        tail = body[boundary:].rstrip().rstrip(";")
        if not tail.strip():
            continue
        if boundary + len(tail) - len(tail.lstrip()) in declarations:
            break  # a declaration has no value
        if (
            await parses(f"(async () => {{{head}\n}})")
            and await parses(f"(async () => (\n{tail}\n))")
            # A line that reads on from the one before it (`+ b`, `(c)`) is not a statement.
            and (head.rstrip().endswith(";") or not head.strip() or not await parses(f"(async () => (0 {tail}\n))"))
        ):
            wrapped = f"(async () => {{{head}\nreturn (\n{tail}\n)}})()"
            break
    # The promise is awaited a round trip later; mark it handled now, or one that rejects first
    # is reported as an unhandled rejection on top of the error the console shows.
    return f"(promise => (promise.catch(() => {{}}), promise))({wrapped})", True
