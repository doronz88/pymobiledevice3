from typing import Optional

import pytest

from pymobiledevice3.services.web_protocol.cdp_repl import rewrite_console_input, rewrite_declarations


@pytest.mark.parametrize(
    ("source", "rewritten", "names"),
    [
        ("let a = 1", "void ( a = 1)", ["a"]),
        ("const a = 1; let b", "void ( a = 1); void ( b = undefined)", ["a", "b"]),
        (
            "let a = 1,\n  b = [1, 2], c\nlet d",
            "void ( a = 1,\n  b = [1, 2], c = undefined\n);void ( d = undefined)",
            list("abcd"),
        ),
        ("x = 1\nconst y = 2", "x = 1\nvoid ( y = 2)", ["y"]),
        ("class A { m() { let x } } foo()", "void (A = class A { m() { let x } }); foo()", ["A"]),
        # A line that reads on from the one before it belongs to the declaration.
        ("const r = fetch(u)\n  .then(x => x)\nfoo()", "void ( r = fetch(u)\n  .then(x => x)\n);foo()", ["r"]),
        ("let f = () => {\n  let z = 1\n}\nf()", "void ( f = () => {\n  let z = 1\n}\n);f()", ["f"]),
        ("let a = x ==\n1", "void ( a = x ==\n1)", ["a"]),
        ("let a = 1 // c\n\n/* x */ a + 1", "void ( a = 1 // c\n\n/* x */ );a + 1", ["a"]),
        # Only a top-level declaration is one the console makes again, and a `var` already can be.
        ("for (let i = 0; i < 2; i++) { const q = 1 }", "for (let i = 0; i < 2; i++) { const q = 1 }", []),
        ("{ let a = 1 }", "{ let a = 1 }", []),
        ("x = class {}", "x = class {}", []),
        ("var v = 1; function f() { let a }", "var v = 1; function f() { let a }", []),
        # The names of a destructuring declaration are not worked out.
        ("const {a, b} = o; let c", "const {a, b} = o; void ( c = undefined)", ["c"]),
        # What only looks like code is left alone.
        ("// let c\nlet d = 'it\\'s; let e'", "// let c\nvoid ( d = 'it\\'s; let e')", ["d"]),
        ("/* ;\nlet a */ x", "/* ;\nlet a */ x", []),
        ("x = `a ${ `let ${1}` }\nlet b`; let y", "x = `a ${ `let ${1}` }\nlet b`; void ( y = undefined)", ["y"]),
        ("x = /[/]'/.test(s); let y = a / b / c", "x = /[/]'/.test(s); void ( y = a / b / c)", ["y"]),
        ("letter = 1; const$ = 2", "letter = 1; const$ = 2", []),
    ],
)
def test_a_program_assigns_to_the_names_it_declares(source: str, rewritten: str, names: list[str]) -> None:
    assert rewrite_declarations(source, False)[::3] == (rewritten, names)


@pytest.mark.parametrize(
    ("source", "rewritten", "lexical", "variables"),
    [
        ("const r = await fetch(u); await r.json()", "void ( r = await fetch(u)); await r.json()", ["r"], []),
        ("let c;\nvar d\nawait c", "void ( c = undefined);\nvoid ( d = undefined\n);await c", ["c"], ["d"]),
        # Nothing declares these: they are made properties of the global object.
        ("let {a, b} = await f()", "void ( {a, b} = await f())", [], []),
        (
            "async function load({a} = {}) { return 1 }\nawait load()",
            "void (load = async function load({a} = {}) { return 1 });\nawait load()",
            [],
            [],
        ),
        ("function* g() {}", "void (g = function* g() {});", [], []),
        ("class K extends B { }\nawait new K()", "void (K = class K extends B { });\nawait new K()", ["K"], []),
        ("for (const i of await f()) { let j = i }", "for (const i of await f()) { let j = i }", [], []),
    ],
)
def test_a_declaration_outlives_the_async_function_it_runs_in(
    source: str, rewritten: str, lexical: list[str], variables: list[str]
) -> None:
    body, _, _, *names = rewrite_declarations(source, True)
    assert (body, names) == (rewritten, [lexical, variables])


def test_statement_starts_and_declarations_are_located() -> None:
    body, boundaries, declarations, _, _ = rewrite_declarations("const r = await f(); r.x\nlet s = 1", True)
    assert body == "void ( r = await f()); r.x\nvoid ( s = 1)"
    assert [body[offset:].split(";")[0].split("\n")[0].strip() for offset in boundaries] == [
        "void ( r = await f())",
        "r.x",
        "void ( s = 1)",
    ]
    assert declarations == {0, body.index("void ( s")}


async def test_a_name_is_declared_before_it_is_assigned_to() -> None:
    """The declaration is made on its own, so that it may fail when the name is a `let` already -
    and one that fails for another reason is what the device is left to report."""
    errors: dict[str, str] = {}
    declared: list[str] = []

    async def parses(source: str) -> bool:
        return "await" not in source or "async" in source

    async def evaluate(source: str) -> Optional[str]:
        declared.append(source)
        return errors.get(source)

    assert await rewrite_console_input("let a = 1; var b = 2", parses, evaluate) == ("void ( a = 1); var b = 2", False)
    assert declared == ["let a;"]
    errors["let a;"] = "SyntaxError: Can't create duplicate variable: 'a'"
    assert (await rewrite_console_input("let a = 1", parses, evaluate))[0] == "void ( a = 1)", "typed a second time"
    errors["let top;"] = "SyntaxError: Can't create duplicate variable that shadows a global property: 'top'"
    assert await rewrite_console_input("let top = 1", parses, evaluate) == ("let top;", False)
    assert await rewrite_console_input("const top = await f()", parses, evaluate) == ("let top;", False)

    declared.clear()
    source, awaited = await rewrite_console_input("var v = await f(); let a = v", parses, evaluate)
    assert awaited and "void ( v = await f()); void ( a = v)" in source
    assert declared == ["let a;", "var v;"]
    declared.clear()
    assert await rewrite_console_input("1 + 1", parses, evaluate) == ("1 + 1", False)
    assert not declared
