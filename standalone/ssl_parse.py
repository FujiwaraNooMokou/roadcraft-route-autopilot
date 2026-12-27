"""SSL source parser: tokenizer + recursive-descent parser producing a plain AST.

Grammar is inferred from the shipped sources (ssl_src/); the parser is checked by parsing all of them:
  python -I ssl_parse.py --all <src_root>
  python -I ssl_parse.py <file.ssc>          # dump AST

AST nodes are `N` objects: `N.k` is the node kind, other attributes depend on the kind (see constructors below).
"""
import glob
import os
import re
import sys


class ParseError(Exception):
    pass


class N:
    def __init__(self, k, line=0, **kw):
        self.k = k
        self.line = line
        self.__dict__.update(kw)

    def __repr__(self):
        fields = ", ".join(f"{a}={v!r}" for a, v in self.__dict__.items() if a not in ("k", "line"))
        return f"{self.k}({fields})"


# ---------------------------------------------------------------- tokenizer

OPS = ["?.", "=>", "==", "!=", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "<<", ">>",
       "(", ")", "[", "]", "<", ">", ",", ".", ":", "=", "+", "-", "*", "/", "%", "!", "?", "&", "|", "^", "~", "$", "@", ";"]
TOK = re.compile(r'''
    (?P<ws>[ \t\r\f]+|\\\n)
  | (?P<lc>//[^\n]*)
  | (?P<bc>/\*.*?\*/)
  | (?P<nl>\n)
  | (?P<dir>\#\w+[^\n]*)
  | (?P<str>"(?:[^"\\\n]|\\.)*")
  | (?P<num>0[xX][0-9a-fA-F]+|\d+\.\d*(?:[eE][-+]?\d+)?f?|\.\d+(?:[eE][-+]?\d+)?f?|\d+(?:[eE][-+]?\d+)f?|\d+f?)
  | (?P<name>[A-Za-z_]\w*)
  | (?P<op>''' + "|".join(re.escape(o) for o in OPS) + r''')
''', re.S | re.X)


class Tok:
    __slots__ = ("t", "v", "line")

    def __init__(self, t, v, line):
        self.t, self.v, self.line = t, v, line

    def __repr__(self):
        return f"{self.t}:{self.v!r}@{self.line}"


def tokenize(src):
    toks, pos, line, depth = [], 0, 1, 0
    while pos < len(src):
        m = TOK.match(src, pos)
        if not m:
            raise ParseError(f"line {line}: bad char {src[pos]!r}")
        kind, text = m.lastgroup, m.group()
        pos = m.end()
        if kind in ("ws", "lc"):
            line += text.count("\n")
            continue
        if kind == "bc":
            line += text.count("\n")
            continue
        if kind == "nl":
            if depth == 0 and toks and toks[-1].t != "nl":
                toks.append(Tok("nl", "\n", line))
            line += 1
            continue
        if kind == "op":
            if text in "([":
                depth += 1
            elif text in ")]":
                depth = max(0, depth - 1)
        if kind == "str" and toks and toks[-1].t == "str":  # "a" "b" -> "ab"
            toks[-1].v = toks[-1].v[:-1] + text[1:]
            continue
        toks.append(Tok(kind, text, line))
    toks.append(Tok("nl", "\n", line))
    toks.append(Tok("eof", "", line))
    # a line starting or ending with a binary operator continues on the next one
    return [t for i, t in enumerate(toks) if not (t.t == "nl" and (
        toks[i + 1].v in CONT and toks[i + 1].t != "str" or i and toks[i - 1].v in CONT and toks[i - 1].t == "op"))]


CONT = {"?", ":", "+", "-", "*", "/", ".", "?.", "and", "or", "==", "!=", "&&", "||"}


# ---------------------------------------------------------------- parser

BINARY = [  # lowest -> highest precedence
    ["or", "||"],
    ["and", "&&"],
    ["|"],
    ["^"],
    ["&"],
    ["==", "!="],
    ["<", ">", "<=", ">=", "is", "as"],
    ["<<", ">>"],
    ["+", "-"],
    ["*", "/", "%"],
]
ASSIGN = {"=", "+=", "-=", "*=", "/=", "%=", "|=", "&="}


class Parser:
    def __init__(self, src):
        self.toks = tokenize(src)
        self.i = 0

    # -- token helpers
    @property
    def tok(self):
        return self.toks[self.i]

    def peek(self, n=1):
        return self.toks[min(self.i + n, len(self.toks) - 1)]

    def at(self, v, t=None):
        tk = self.tok
        return tk.v == v and (t is None or tk.t == t) and tk.t in ("op", "name")

    def eat(self, v):
        if self.at(v):
            self.i += 1
            return True
        return False

    def expect(self, v):
        if not self.eat(v):
            self.err(f"expected {v!r}")

    def name(self):
        tk = self.tok
        if tk.t != "name":
            self.err("expected name")
        self.i += 1
        return tk.v

    def err(self, msg):
        raise ParseError(f"line {self.tok.line}: {msg}, got {self.tok.v!r}")

    def skip_nl(self):
        while self.tok.t in ("nl", "dir") and not self.tok.v.startswith("#file"):
            self.i += 1

    def end_line(self):
        if self.tok.t != "nl":
            self.err("expected end of line")
        self.skip_nl()

    # -- module
    def module(self):
        mod = N("module", file=None, imports=[], decls=[])
        self.skip_nl()
        while self.tok.t != "eof":
            tk = self.tok
            if tk.t == "dir":
                if tk.v.startswith("#file"):
                    mod.file = re.match(r'#file\s+"(.*)"', tk.v).group(1)
                self.i += 1
                self.skip_nl()
                continue
            if self.at("import"):
                self.i += 1
                parts = [self.name()]
                while self.eat("."):
                    parts.append(self.name())
                mod.imports.append(".".join(parts))
                self.end_line()
                continue
            mod.decls.append(self.decl(top=True))
        return mod

    def attrs(self):
        out = []
        while self.at("["):
            self.i += 1
            line = self.tok.line
            name = self.name()
            args = []
            if self.eat("("):
                while not self.at(")"):
                    if self.tok.t == "name" and self.peek().v == "=":
                        key = self.name()
                        self.i += 1
                        args.append(N("named", self.tok.line, name=key, value=self.expr()))
                    else:
                        args.append(self.expr())
                    if not self.eat(","):
                        break
                self.expect(")")
            self.expect("]")
            out.append(N("attr", line, name=name, args=args))
            if self.tok.t == "nl":
                self.skip_nl()
        return out

    MODS = ("native", "abstract", "static", "override", "public", "private")

    def decl(self, top=False, iface=False):
        attrs = self.attrs()
        line = self.tok.line
        mods = []
        while self.tok.t == "name" and self.tok.v in self.MODS:
            mods.append(self.name())
        kw = self.tok.v if self.tok.t == "name" else None
        if kw == "handle":
            self.i += 1
            name = self.name()
            self.end_line()
            return N("handle", line, name=name, attrs=attrs)
        if kw == "interface":
            self.i += 1
            name = self.name()
            parents = []
            if self.eat(":"):
                parents.append(self.type_())
                while self.eat(","):
                    parents.append(self.type_())
            self.end_line()
            members = []
            while not self.at("end"):
                members.append(self.decl(iface=True))
            self.expect("end")
            self.end_line()
            return N("interface", line, name=name, parents=parents, mods=mods, attrs=attrs, members=members)
        if kw == "class":
            self.i += 1
            name = self.name()
            parent = self.type_() if self.eat(":") else None
            self.end_line()
            members = []
            while not self.at("end"):
                members.append(self.decl())
            self.expect("end")
            self.end_line()
            return N("class", line, name=name, parent=parent, mods=mods, attrs=attrs, members=members)
        if kw == "enum":
            self.i += 1
            name = self.name()
            base = self.type_() if self.eat(":") else None
            self.end_line()
            items = []
            while not self.at("end"):
                ia = self.attrs()
                iline = self.tok.line
                iname = self.name()
                val = self.expr() if self.eat("=") else None
                self.eat(",")
                items.append(N("enumitem", iline, name=iname, value=val, attrs=ia))
                self.end_line()
            self.expect("end")
            self.end_line()
            return N("enum", line, name=name, base=base, mods=mods, attrs=attrs, items=items)
        if kw in ("var", "const"):
            self.i += 1
            glob = self.eat("$")
            name = ("$" if glob else "") + self.name()
            typ = self.type_() if self.eat(":") else None
            init = self.expr() if self.eat("=") else None
            self.end_line()
            return N(kw, line, name=name, type=typ, init=init, mods=mods, attrs=attrs)
        if kw == "implements":
            self.i += 1
            ts = [self.type_()]
            while self.eat(","):
                ts.append(self.type_())
            self.end_line()
            return N("implements", line, types=ts, attrs=attrs)
        if kw == "constructor":
            self.i += 1
            if self.eat("="):
                self.expect("delete")
                self.end_line()
                return N("ctor_delete", line, attrs=attrs)
            params = self.params()
            body = None if "native" in mods else self.body_end()
            if body is None:
                self.end_line()
            return N("ctor", line, params=params, body=body, mods=mods, attrs=attrs)
        if kw in ("event", "delegate"):
            self.i += 1
            name = self.name()
            params = self.params()
            ret = self.type_() if self.eat(":") else None
            self.end_line()
            return N(kw, line, name=name, params=params, ret=ret, mods=mods, attrs=attrs)
        if kw in ("func", "handler", "operator") or (mods and mods[-1] == "override"):
            if kw in ("func", "handler", "operator"):
                self.i += 1
            else:
                kw = "override"
                mods = mods[:-1]
            if kw == "operator":
                name = "operator"
                while not (self.at("(") and not (self.peek().v == ")" and self.peek(2).v == "(")):
                    name += self.tok.v
                    self.i += 1
            else:
                name = self.name()
            tparams = []
            if self.eat("<"):
                tparams.append(self.name())
                while self.eat(","):
                    tparams.append(self.name())
                self.expect(">")
            params = self.params()
            ret = self.type_() if self.eat(":") else None
            if "native" in mods or "abstract" in mods or iface:
                self.end_line()
                body = None
            else:
                body = self.body_end()
            return N("func", line, kind=kw, name=name, tparams=tparams, params=params, ret=ret, body=body,
                     mods=mods, attrs=attrs)
        self.err("declaration expected")

    def params(self):
        self.expect("(")
        out = []
        while not self.at(")"):
            line = self.tok.line
            pattrs = self.attrs()
            mods = []
            while self.tok.t == "name" and self.tok.v in ("ref", "out") and self.peek().t == "name":
                mods.append(self.name())
            name = self.name()
            typ = self.type_() if self.eat(":") else None
            default = self.expr() if self.eat("=") else None
            out.append(N("param", line, name=name, type=typ, default=default, mods=mods, attrs=pattrs))
            if not self.eat(","):
                break
        self.expect(")")
        return out

    def type_(self):
        line = self.tok.line
        if self.at("delegate"):
            self.i += 1
            params = self.params()
            ret = self.type_() if self.eat(":") else None
            return N("tdelegate", line, params=params, ret=ret)
        parts = [self.name()]
        while self.at(".") and self.peek().t == "name":
            self.i += 1
            parts.append(self.name())
        args = []
        if self.at("<"):
            self.i += 1
            args.append(self.type_())
            while self.eat(","):
                args.append(self.type_())
            self.close_angle()
        return N("type", line, name=".".join(parts), args=args)

    def close_angle(self):
        tk = self.tok
        if tk.v == ">":
            self.i += 1
        elif tk.v == ">>":  # nested generic close: split the token (in the list, so backtracking sees it too)
            self.toks[self.i:self.i + 1] = [Tok("op", ">", tk.line), Tok("op", ">", tk.line)]
            self.i += 1
        else:
            self.err("expected '>'")

    # -- statements
    def body_end(self):
        self.end_line()
        body = self.block(("end",))
        self.expect("end")
        self.end_line()
        return body

    def block(self, stops):
        out = []
        while not (self.tok.t == "name" and self.tok.v in stops):
            if self.tok.t == "eof":
                self.err("unexpected eof")
            out.append(self.stmt())
        return out

    def stmt(self):
        line = self.tok.line
        tk = self.tok
        kw = tk.v if tk.t == "name" else None
        if kw in ("var", "const"):
            self.i += 1
            name = self.name()
            typ = self.type_() if self.eat(":") else None
            init = self.expr() if self.eat("=") else None
            self.end_line()
            return N("svar", line, name=name, type=typ, init=init, const=kw == "const")
        if kw == "if":
            self.i += 1
            arms = [(self.expr(), None)]
            self.end_line()
            arms[0] = (arms[0][0], self.block(("elif", "else", "end")))
            els = None
            while True:
                if self.eat("elif"):
                    c = self.expr()
                    self.end_line()
                    arms.append((c, self.block(("elif", "else", "end"))))
                elif self.eat("else"):
                    if self.at("if"):  # `else if` on one line
                        self.i += 1
                        c = self.expr()
                        self.end_line()
                        arms.append((c, self.block(("elif", "else", "end"))))
                        continue
                    self.end_line()
                    els = self.block(("end",))
                else:
                    break
            self.expect("end")
            self.end_line()
            return N("if", line, arms=arms, els=els)
        if kw in ("repeat", "do") and self.peek().t == "nl":
            self.i += 1
            self.end_line()
            body = self.block(("until",))
            self.expect("until")
            c = self.expr()
            self.end_line()
            return N("repeat", line, cond=c, body=body)
        if kw == "while":
            self.i += 1
            c = self.expr()
            self.end_line()
            body = self.block(("end",))
            self.expect("end")
            self.end_line()
            return N("while", line, cond=c, body=body)
        if kw == "for" and self.peek().v == "(":
            self.i += 2
            init = self.simple_stmt() if not self.at(";") else None
            self.expect(";")
            cond = self.expr() if not self.at(";") else None
            self.expect(";")
            step = self.simple_stmt() if not self.at(")") else None
            self.expect(")")
            self.end_line()
            body = self.block(("end",))
            self.expect("end")
            self.end_line()
            return N("cfor", line, init=init, cond=cond, step=step, body=body)
        if kw == "for":
            self.i += 1
            decl = self.eat("var")
            names = [self.name()]
            vtype = self.type_() if self.eat(":") else None
            while self.eat(","):
                names.append(self.name())
            if self.eat("in"):
                it = self.expr()
                self.end_line()
                body = self.block(("end",))
                self.expect("end")
                self.end_line()
                return N("forin", line, names=names, decl=decl, iter=it, body=body)
            self.expect("=")
            start = self.expr()
            down = False
            if self.eat("downto"):
                down = True
            else:
                self.expect("to")
            stop = self.expr()
            step = self.expr() if self.eat("step") else None
            self.end_line()
            body = self.block(("end",))
            self.expect("end")
            self.end_line()
            return N("forto", line, name=names[0], vtype=vtype, decl=decl, start=start, stop=stop, step=step, down=down,
                     body=body)
        if kw == "return":
            self.i += 1
            val = None if self.tok.t == "nl" else self.expr()
            self.end_line()
            return N("return", line, value=val)
        if kw in ("break", "continue"):
            self.i += 1
            self.end_line()
            return N(kw, line)
        st = self.simple_stmt()
        self.end_line()
        return st

    def simple_stmt(self):
        """var / assignment / expression without the line end (also used inside `for (;;)`)."""
        line = self.tok.line
        if self.eat("var"):
            name = self.name()
            typ = self.type_() if self.eat(":") else None
            init = self.expr() if self.eat("=") else None
            return N("svar", line, name=name, type=typ, init=init, const=False)
        e = self.expr()
        if self.tok.t == "op" and self.tok.v in ASSIGN:
            op = self.tok.v
            self.i += 1
            return N("assign", line, op=op, target=e, value=self.expr())
        return N("sexpr", line, expr=e)

    # -- expressions
    def expr(self):
        line = self.tok.line
        c = self.binary(0)
        if self.at("?"):
            self.i += 1
            a = self.expr()
            self.expect(":")
            b = self.expr()
            return N("ternary", line, cond=c, a=a, b=b)
        return c

    def binary(self, lvl):
        if lvl == len(BINARY):
            return self.unary()
        ops = BINARY[lvl]
        left = self.binary(lvl + 1)
        while self.tok.t in ("op", "name") and self.tok.v in ops:
            line = self.tok.line
            op = self.tok.v
            self.i += 1
            if op in ("is", "as"):
                right = self.type_()
            else:
                right = self.binary(lvl + 1)
            left = N("bin", line, op=op, a=left, b=right)
        return left

    def unary(self):
        line = self.tok.line
        if self.tok.v in ("-", "!", "~") and self.tok.t == "op" or self.at("not"):
            op = self.tok.v
            self.i += 1
            return N("un", line, op="!" if op == "not" else op, a=self.unary())
        return self.postfix(self.primary())

    def postfix(self, e):
        while True:
            line = self.tok.line
            if self.at(".") or self.at("?."):
                safe = self.tok.v == "?."
                self.i += 1
                name = self.name()
                targs = self.try_targs()
                e = N("member", line, obj=e, name=name, safe=safe, targs=targs)
            elif self.at("("):
                e = N("call", line, fn=e, args=self.args())
            elif self.at("["):
                self.i += 1
                idx = self.expr()
                self.expect("]")
                e = N("index", line, obj=e, idx=idx)
            else:
                return e

    def args(self):
        self.expect("(")
        out = []
        while not self.at(")"):
            out.append(self.expr())
            if not self.eat(","):
                break
        self.expect(")")
        return out

    def try_targs(self):
        """`<T, U>` directly before `(` -> generic arguments; otherwise leave `<` as an operator."""
        if not self.at("<"):
            return []
        save = self.i
        try:
            self.i += 1
            targs = [self.type_()]
            while self.eat(","):
                targs.append(self.type_())
            self.close_angle()
            if self.at("("):
                return targs
        except ParseError:
            pass
        self.i = save
        return []

    def is_lambda(self):
        j = self.i + 1
        depth = 1
        while depth:
            t = self.toks[j]
            if t.t == "eof":
                return False
            if t.v in ("(", "["):
                depth += 1
            elif t.v in (")", "]"):
                depth -= 1
            j += 1
        return self.toks[j].v == "=>"

    def is_cast(self):
        """`(Type)operand`: parenthesised type name followed by something that starts an operand."""
        save = self.i
        try:
            self.i += 1
            if self.tok.t != "name" or self.tok.v in ("not", "null", "true", "false", "this", "new", "parent"):
                return False
            self.type_()
            if not self.at(")"):
                return False
            nxt = self.peek()
            return nxt.t in ("name", "num", "str") and nxt.v not in ("and", "or", "is", "as", "not") or \
                nxt.v in ("(", "$", "!", "[")
        except ParseError:
            return False
        finally:
            self.i = save

    def primary(self):
        tk = self.tok
        line = tk.line
        if tk.t == "num":
            self.i += 1
            v = tk.v.rstrip("f") if not tk.v.lower().startswith("0x") else tk.v
            if v.lower().startswith("0x"):
                return N("int", line, value=int(v, 16))
            if re.fullmatch(r"\d+", v):
                return N("int", line, value=int(v))
            return N("float", line, value=float(v), text=tk.v)
        if tk.t == "str":
            self.i += 1
            return N("str", line, value=unescape(tk.v[1:-1]))
        if tk.t == "op":
            if tk.v == "(":
                if self.is_lambda():
                    params = self.params()
                    self.expect("=>")
                    return N("lambda", line, params=params, body=self.expr())
                if self.is_cast():
                    self.i += 1
                    t = self.type_()
                    self.expect(")")
                    return N("cast", line, type=t, a=self.unary())
                self.i += 1
                e = self.expr()
                self.expect(")")
                return N("paren", line, a=e)
            if tk.v == "$":
                self.i += 1
                return N("global", line, name=self.name())
            if tk.v == "[":
                self.i += 1
                items = []
                while not self.at("]"):
                    items.append(self.expr())
                    if not self.eat(","):
                        break
                self.expect("]")
                return N("arraylit", line, items=items)
        if tk.t == "name":
            v = tk.v
            if v in ("true", "false"):
                self.i += 1
                return N("bool", line, value=v == "true")
            if v == "null":
                self.i += 1
                return N("null", line)
            if v == "this":
                self.i += 1
                return N("this", line)
            if v == "parent":
                self.i += 1
                return N("parent", line)
            if v == "new":
                self.i += 1
                t = self.type_()
                args = self.args() if self.at("(") else []
                return N("new", line, type=t, args=args)
            if v in ("typeof", "cast") and self.peek().v in ("(", "<"):
                self.i += 1
                targs = self.try_targs()
                return N("call", line, fn=N("name", line, name=v, targs=targs), args=self.args())
            self.i += 1
            return N("name", line, name=v, targs=self.try_targs())
        self.err("expression expected")


def unescape(s):
    esc = {"n": "\n", "t": "\t", "r": "\r", "0": "\0"}
    return re.sub(r"\\(.)", lambda m: esc.get(m.group(1), m.group(1)), s)


def parse(src):
    return Parser(src).module()


def parse_all(root):
    files = sorted(glob.glob(os.path.join(root, "ssl", "**", "*.ss[cl]"), recursive=True))
    bad = []
    for f in files:
        try:
            parse(open(f, encoding="utf-8", errors="replace").read())
        except (ParseError, RecursionError) as e:
            bad.append((f, str(e)))
    print(f"parsed {len(files) - len(bad)}/{len(files)}")
    for f, e in bad[:25]:
        print(" ", os.path.relpath(f, root), e)
    return bad


if __name__ == "__main__":
    if sys.argv[1] == "--all":
        parse_all(sys.argv[2])
    else:
        m = parse(open(sys.argv[1], encoding="utf-8").read())
        for d in m.decls:
            print(d)
