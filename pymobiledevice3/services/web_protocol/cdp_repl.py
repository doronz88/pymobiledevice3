"""Source rewriting behind Chrome's `replMode`, the way a console evaluates what is typed into it.

V8 has a REPL mode: `let`, `const` and `class` can be declared again, and `await` works at the top
level. JavaScriptCore has neither, so the source is rewritten instead: a declaration is split into
declaring the name, which is done once (`let a;`) and may fail harmlessly the next time, and
assigning to it, which can be done any number of times and from inside an async function. The
name stays the global `let` it was typed as - a `var` would be a property of the global object,
where `let name` or `let length` would overwrite the page's own.

That needs to know where a top-level statement starts and which names it declares, which takes a
scanner but not a parser: strings, templates, comments and regular expressions are skipped, and
brackets are counted.

The scanner can misjudge (a `/` it takes for a division, a line break that does not end a
statement), so a caller must have the device parse a rewritten source before running it.

Nothing here talks to a device: the caller passes in how to ask it whether a source parses.
"""

import re
from collections.abc import Awaitable
from typing import Callable, Optional

# How many places the last statement of console input may start at are tried, from the end.
LAST_STATEMENT_CANDIDATES = 4

_WORD = re.compile(r"[\w$]+")
_DECLARATION = re.compile(
    r"(?P<variable>let|const|var)(?![\w$])"
    r"|class(?![\w$])\s*(?P<class>[\w$]+)"
    r"|(?:async\s+)?function(?![\w$])\s*\*?\s*(?P<function>[\w$]+)"
)
_INITIALIZER = re.compile(r"\s*=(?!=)")
_PATTERN = re.compile(r"\s*[{\[]")
# A line ending in one of these, or the next one starting with one, is one statement with it.
_LINE_READS_ON_AFTER = ",=:+-*/%&|^<>?.(![{~"
_LINE_READS_ON_BEFORE = ".+-*/%&|^<>?:,=([`"
# What the device says of a name that is already a `let`, as opposed to one that cannot be made.
ALREADY_DECLARED = "Can't create duplicate variable: "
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


def rewrite_declarations(source: str, in_async: bool) -> tuple[str, list[int], set[int], list[str], list[str]]:
    """Turn the top-level declarations of console input into assignments.

    `let a = 1, b` becomes `void (a = 1, b = undefined)` and `class A {}` becomes
    `void (A = class A {});`, the names to be declared with `let` beforehand. A destructuring
    declaration is left as typed: the names in it are not worked out.

    Inside the async function that top-level `await` is wrapped in (`in_async`) every declaration
    would be local to that function, so there a `var`, a function and a destructuring declaration
    are assignments too - the latter two to names nothing declared, which makes them properties
    of the global object.

    Returns the rewritten source, the offsets in it where a top-level statement may start, those
    of them where a rewritten variable declaration starts, and the names to declare beforehand
    with `let` and with `var`.
    """
    out: list[str] = []
    length = 0
    boundaries = [0]
    declarations: set[int] = set()
    lexical: list[str] = []
    variables: list[str] = []
    depth = 0
    statement_start = True
    previous = ""
    closing = False  # a rewritten class or function still needs `);` after its closing brace
    declaring: Optional[list[str]] = None  # the names list of the variable declaration being rewritten
    expect_name = False
    line_ended_at: Optional[int] = None  # where a line ended that may have ended the declaration

    def emit(text: str) -> None:
        nonlocal length
        out.append(text)
        length += len(text)

    position = 0
    while position < len(source):
        char = source[position]
        if char in " \t\r\n":
            if char == "\n" and depth == 0:
                if declaring is not None and line_ended_at is None and previous not in _LINE_READS_ON_AFTER:
                    line_ended_at = length
                statement_start = True
                boundaries.append(length + 1)
            emit(char)
            position += 1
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
        if line_ended_at is not None:
            if char in _LINE_READS_ON_BEFORE:
                statement_start = False
            else:
                emit(");")  # the line break that ended the statement is inside the parentheses now
                declaring = None
                boundaries = [boundary for boundary in boundaries if boundary <= line_ended_at] + [length]
            line_ended_at = None
        suffix = ""
        if char in "'\"":
            end = _skip_quoted(source, position)
        elif char == "`":
            end = _skip_template(source, position)
        elif char == "/" and (not previous or previous in _BEFORE_A_REGEX):
            end = _skip_regex(source, position)
        elif word := _WORD.match(source, position):
            end = word.end()
            if declaring is not None and expect_name:
                declaring.append(word[0])
                suffix = "" if _INITIALIZER.match(source, end) else " = undefined"
                expect_name = False
            elif declaring is None and statement_start and depth == 0:
                declaration = _DECLARATION.match(source, position)
                if declaration is not None and declaration["variable"]:
                    pattern = _PATTERN.match(source, declaration.end()) is not None
                    if in_async or (declaration["variable"] != "var" and not pattern):
                        declarations.add(length)
                        emit("void (")
                        declaring = variables if declaration["variable"] == "var" else lexical
                        expect_name = not pattern
                        statement_start = False
                        position = end
                        continue
                elif declaration is not None and (declaration["class"] or in_async):
                    name = declaration["class"] or declaration["function"]
                    if declaration["class"]:
                        lexical.append(name)
                    emit(f"void ({name} = ")
                    closing = True
        else:
            end = position + 1
            expect_name = False
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
                if char == "}" and depth == 0 and closing:
                    closing = False
                    suffix = ");"
            elif depth == 0 and declaring is not None:
                if char == ",":
                    expect_name = True
                elif char == ";":
                    emit(")")
                    declaring = None
        emit(source[position:end] + suffix)
        previous = source[end - 1]
        statement_start = depth == 0 and char in ";}"
        if char == ";" and depth == 0:
            boundaries.append(length)
        position = end
    if declaring is not None:
        emit(")")
    return "".join(out), boundaries, declarations, lexical, variables


async def rewrite_console_input(
    source: str,
    parses: Callable[[str], Awaitable[bool]],
    evaluate: Callable[[str], Awaitable[Optional[str]]],
) -> tuple[str, bool]:
    """Give console input the two things V8's REPL mode adds.

    A `let`, `const` or `class` can be declared again, and `await` works at the top level;
    JavaScriptCore refuses both. `parses` asks the device whether a source parses
    (`Runtime.parse`), and every rewritten source is put to it first: one that does not parse is
    not used. `evaluate` runs a source on the device and returns the description of what it threw,
    if it threw; it is used for the declarations alone.

    Returns the source to evaluate, and whether it evaluates to a promise to await for the result.
    """
    if await parses(source):
        rewritten, _, _, lexical, variables = rewrite_declarations(source, False)
        if rewritten == source or not await parses(rewritten):
            return source, False
        awaited = False
    else:
        # Not a program. With a top-level `await` it is the body of an async function - whose
        # last statement, if that is an expression, is what the console shows.
        if "await" not in source:
            return source, False
        body, boundaries, declarations, lexical, variables = rewrite_declarations(source, True)
        if not await parses(f"(async () => {{{body}\n}})"):
            body, boundaries, declarations, lexical, variables = source, [0], set[int](), [], []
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
        # The promise is awaited a round trip later; mark it handled now, or one that rejects
        # first is reported as an unhandled rejection on top of the error the console shows.
        rewritten = f"(promise => (promise.catch(() => {{}}), promise))({wrapped})"
        awaited = True
    for declaration in [f"let {name};" for name in lexical] + [f"var {name};" for name in variables]:
        error = await evaluate(declaration)
        if error is not None and ALREADY_DECLARED not in error:
            # A name that cannot be declared (`let top`, or one that is a `var` or a function
            # already). Assigning to it instead would write to what is there: let the device say
            # so, in its own words.
            return declaration, False
    return rewritten, awaited
