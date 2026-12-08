import pytest

from pymobiledevice3.services.web_protocol.cdp_repl import rewrite_declarations


@pytest.mark.parametrize(
    ("source", "rewritten"),
    [
        ("let a = 1", "var a = 1"),
        ("const {a, b} = o; let c = 2", "var {a, b} = o; var c = 2"),
        ("x = 1\nconst y = 2", "x = 1\nvar y = 2"),
        ("class A { m() { let x } } foo()", "var A = class A { m() { let x } }; foo()"),
        # Only a top-level declaration is one the console makes again.
        ("for (let i = 0; i < 2; i++) { const q = 1 }", "for (let i = 0; i < 2; i++) { const q = 1 }"),
        ("{ let a = 1 }", "{ let a = 1 }"),
        ("x = class {}", "x = class {}"),
        ("var v = 1; function f() { let a }", "var v = 1; function f() { let a }"),
        # What only looks like code is left alone.
        ("// let c\nlet d = 'it\\'s; let e'", "// let c\nvar d = 'it\\'s; let e'"),
        ("/* ;\nlet a */ x", "/* ;\nlet a */ x"),
        ("x = `a ${ `let ${1}` }\nlet b`; let y", "x = `a ${ `let ${1}` }\nlet b`; var y"),
        ("x = /[/]'/.test(s); let y = a / b / c", "x = /[/]'/.test(s); var y = a / b / c"),
        ("letter = 1; const$ = 2", "letter = 1; const$ = 2"),
    ],
)
def test_a_program_can_declare_its_names_again(source: str, rewritten: str) -> None:
    assert rewrite_declarations(source, False)[0] == rewritten


@pytest.mark.parametrize(
    ("source", "rewritten"),
    [
        ("const r = await fetch(u); await r.json()", "0, r = await fetch(u); await r.json()"),
        ("let {a, b} = await f()", "0, {a, b} = await f()"),
        ("let c;\nvar d\nawait c", "c = undefined;\nd = undefined\nawait c"),
        (
            "async function load({a} = {}) { return 1 }\nawait load()",
            "load = async function load({a} = {}) { return 1 };\nawait load()",
        ),
        ("function* g() {}", "g = function* g() {};"),
        ("class K extends B { }\nawait new K()", "K = class K extends B { };\nawait new K()"),
        ("for (const i of await f()) { let j = i }", "for (const i of await f()) { let j = i }"),
    ],
)
def test_a_declaration_outlives_the_async_function_it_runs_in(source: str, rewritten: str) -> None:
    assert rewrite_declarations(source, True)[0] == rewritten


def test_statement_starts_and_declarations_are_located() -> None:
    body, boundaries, declarations = rewrite_declarations("const r = await f(); r.x\nlet s = 1", True)
    assert body == "0, r = await f(); r.x\n0, s = 1"
    assert [body[offset:].split(";")[0].split("\n")[0].strip() for offset in boundaries] == [
        "0, r = await f()",
        "r.x",
        "0, s = 1",
    ]
    assert declarations == {0, body.index("0, s")}
