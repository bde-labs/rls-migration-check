import re
from typing import List, Optional, Tuple


FILE_LIMIT = 1048576
EXPR_WORD = re.compile(r'[A-Za-z_][A-Za-z_0-9$]*|[0-9]+')
LINE_END = re.compile(r'[\r\n]')


class ParseError(Exception):
    pass


def blank_comments_and_strings(text):
    # type: (str) -> str
    out = []
    i = 0
    n = len(text)

    def same_len_blank(chunk):
        return "".join("\n" if ch == "\n" else " " for ch in chunk)

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == '"':
            start = i
            i += 1
            while i < n:
                if text[i] == '"':
                    if i + 1 < n and text[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(text[start:i])
            continue
        if ch == "-" and nxt == "-":
            start = i
            i += 2
            while i < n and text[i] not in "\r\n":
                i += 1
            out.append(same_len_blank(text[start:i]))
            continue
        if ch == "/" and nxt == "*":
            start = i
            i += 2
            depth = 1
            while i < n and depth:
                if text.startswith("/*", i):
                    depth += 1
                    i += 2
                elif text.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            out.append(same_len_blank(text[start:i]))
            continue
        if ch == "$" and (i == 0 or not (text[i-1].isalnum() or text[i-1] in "_$")):
            m = re.match(r"\$([A-Za-z0-9_]*)\$", text[i:])
            if m:
                tag = m.group(0)
                start = i
                i += len(tag)
                end = text.find(tag, i)
                if end == -1:
                    i = n
                else:
                    i = end + len(tag)
                out.append(same_len_blank(text[start:i]))
                continue
        if (ch == "E" or ch == "e") and nxt == "'":
            start = i
            i += 2
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == "'":
                    if i + 1 < n and text[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(same_len_blank(text[start:i]))
            continue
        if ch == "'":
            start = i
            i += 1
            while i < n:
                if text[i] == "'" and i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                if text[i] == "'":
                    i += 1
                    break
                i += 1
            out.append(same_len_blank(text[start:i]))
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _starts_create_routine(blanked, start):
    # type: (str, int) -> bool
    i = match_keyword(blanked, start, "create")
    if i is None:
        return False
    or_rep = match_keyword_seq(blanked, i, ("or", "replace"))
    if or_rep is not None:
        i = or_rep
    return (match_keyword(blanked, i, "function") is not None
            or match_keyword(blanked, i, "procedure") is not None)


def _prev_non_ws_char(s, i):
    # type: (str, int) -> str
    j = i - 1
    while j >= 0 and s[j] in " \t\r\n":
        j -= 1
    return s[j] if j >= 0 else ""


def _split_top_level_commas(blanked, start):
    # type: (str, int) -> List[str]
    parts = []
    part_start = start
    depth = 0
    quoted = False
    i = start
    n = len(blanked)
    while i < n:
        ch = blanked[i]
        if ch == '"':
            if quoted and i + 1 < n and blanked[i + 1] == '"':
                i += 2
                continue
            quoted = not quoted
        elif not quoted:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                parts.append(blanked[part_start:i])
                part_start = i + 1
        i += 1
    parts.append(blanked[part_start:])
    return parts


def split_statements(original, blanked):
    # type: (str, str) -> List[Tuple[int, str, str]]
    statements = []
    start = 0
    i = 0
    n = len(blanked)
    quoted = False
    paren_depth = 0
    atomic_depth = 0
    is_routine = None  # type: Optional[bool]
    while i < n:
        ch = blanked[i]
        if ch == '"':
            if quoted and i + 1 < n and blanked[i + 1] == '"':
                i += 2
                continue
            quoted = not quoted
            i += 1
            continue
        if quoted:
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            i += 1
            continue
        if ch == ")":
            paren_depth = max(0, paren_depth - 1)
            i += 1
            continue
        if ch == ";" and atomic_depth == 0:
            stmt_orig = original[start:i]
            stmt_blank = blanked[start:i]
            if stmt_blank.strip():
                statements.append((start, stmt_orig, stmt_blank))
            start = i + 1
            paren_depth = 0
            is_routine = None
            i += 1
            continue
        if (ch.isalpha() or ch == "_") and (i == 0 or not (blanked[i - 1].isalnum() or blanked[i - 1] in "_$")):
            end = i + 1
            while end < n and (blanked[end].isalnum() or blanked[end] in "_$"):
                end += 1
            word = blanked[i:end].lower()
            prev_ch = _prev_non_ws_char(blanked, i)
            if atomic_depth > 0:
                if prev_ch != ".":
                    if word == "case":
                        atomic_depth += 1
                    elif word == "begin":
                        after_atomic = match_keyword(blanked, end, "atomic")
                        if after_atomic is not None:
                            atomic_depth += 1
                            i = after_atomic
                            continue
                    elif word == "end":
                        atomic_depth -= 1
            elif paren_depth == 0 and word == "begin" and prev_ch != ".":
                if is_routine is None:
                    is_routine = _starts_create_routine(blanked, start)
                if is_routine:
                    after_atomic = match_keyword(blanked, end, "atomic")
                    if (after_atomic is not None and not re.search(
                            r"(?:=|,|\.|\bto|\breturns|\bsetof|\blanguage|\bsupport|\btype)\s*$",
                            blanked[start:i], re.I)):
                        atomic_depth = 1
                        i = after_atomic
                        continue
            i = end
            continue
        i += 1
    stmt_orig = original[start:]
    stmt_blank = blanked[start:]
    if stmt_blank.strip():
        statements.append((start, stmt_orig, stmt_blank))
    return statements


def skip_ws(s, i):
    # type: (str, int) -> int
    n = len(s)
    while i < n and s[i] in " \t\r\n":
        i += 1
    return i


def parse_ident(blanked, i):
    # type: (str, int) -> Optional[Tuple[str, int]]
    i = skip_ws(blanked, i)
    n = len(blanked)
    if i >= n:
        return None
    # optional schema
    def one_name(j):
        # type: (int) -> Optional[Tuple[str, int]]
        j = skip_ws(blanked, j)
        if j >= n:
            return None
        if blanked[j] == '"':
            k = j + 1
            parts = []
            while k < n:
                if blanked[k] == '"':
                    if k + 1 < n and blanked[k + 1] == '"':
                        parts.append('"')
                        k += 2
                        continue
                    break
                parts.append(blanked[k])
                k += 1
            if k >= n:
                return None
            return (''.join(parts), k + 1)
        if not (blanked[j].isalpha() or blanked[j] == "_"):
            return None
        k = j + 1
        while k < n and (blanked[k].isalnum() or blanked[k] in "_$"):
            k += 1
        return (blanked[j:k].lower(), k)

    first = one_name(i)
    if first is None:
        return None
    name, j = first
    j = skip_ws(blanked, j)
    if j < n and blanked[j] == ".":
        second = one_name(j + 1)
        if second is None:
            return None
        schema = name
        name, j = second
        if schema != "public":
            return ("__other_schema__", j)
    return (name, j)


def match_keyword(blanked, i, word):
    # type: (str, int, str) -> Optional[int]
    i = skip_ws(blanked, i)
    n = len(blanked)
    end = i + len(word)
    if end <= n and blanked[i:end].lower() == word.lower():
        if end == n or not (blanked[end].isalnum() or blanked[end] in "_$"):
            return end
    return None


def match_keyword_seq(blanked, i, words):
    # type: (str, int, Tuple[str, ...]) -> Optional[int]
    for word in words:
        nxt = match_keyword(blanked, i, word)
        if nxt is None:
            return None
        i = nxt
    return i


def extract_paren(blanked, original, i):
    # type: (str, str, int) -> Optional[Tuple[str, int]]
    i = skip_ws(blanked, i)
    if i >= len(blanked) or blanked[i] != "(":
        return None
    depth = 0
    quoted = False
    j = i
    n = len(blanked)
    while j < n:
        char = blanked[j]
        # Quoted identifiers ("status)", with "" escapes) stay in the blanked
        # text, so their parentheses must not change the depth.
        if char == '"':
            if quoted and j + 1 < n and blanked[j + 1] == '"':
                j += 2
                continue
            quoted = not quoted
        elif not quoted:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    inner_orig = original[i + 1:j]
                    return (inner_orig, j + 1)
        j += 1
    return None


def end_table_columns(blanked, i):
    # type: (str, int) -> Optional[int]
    """Find the end of a column list without treating quoted names as SQL."""
    depth = 0
    quoted = False
    while i < len(blanked):
        char = blanked[i]
        if char == '"':
            if quoted and i + 1 < len(blanked) and blanked[i + 1] == '"':
                i += 2
                continue
            quoted = not quoted
        elif not quoted:
            if char == '(':
                depth += 1
            elif char == ')':
                depth -= 1
                if depth == 0:
                    return i + 1
        i += 1
    return None


def unsupported_table_suffix(blanked, i):
    # type: (str, int) -> bool
    """Find unsupported top-level suffixes outside quoted names and options."""
    depth = 0
    quoted = False
    while i < len(blanked):
        char = blanked[i]
        if char == '"':
            if quoted and i + 1 < len(blanked) and blanked[i + 1] == '"':
                i += 2
                continue
            quoted = not quoted
        elif not quoted:
            if char == '(':
                depth += 1
            elif char == ')':
                depth = max(0, depth - 1)
            elif (depth == 0 and (char.isalpha() or char == '_') and
                  (i == 0 or not (blanked[i - 1].isalnum() or blanked[i - 1] in '_$'))):
                inheritance = match_keyword(blanked, i, 'inherits')
                if ((inheritance is not None and skip_ws(blanked, inheritance) < len(blanked) and
                     blanked[skip_ws(blanked, inheritance)] == '(') or
                        match_keyword(blanked, i, 'as') is not None or
                        match_keyword_seq(blanked, i, ('partition', 'by')) is not None or
                        match_keyword_seq(blanked, i, ('partition', 'of')) is not None):
                    return True
        i += 1
    return False


def normalize_expr(text):
    # type: (str) -> str
    tokens = []
    i = 0
    while i < len(text):
        if text.startswith('--', i):
            end = LINE_END.search(text, i + 2)
            i = end.start() if end else len(text)
        elif text.startswith('/*', i):
            depth = 1
            i += 2
            while i < len(text) and depth:
                if text.startswith('/*', i):
                    depth += 1
                    i += 2
                elif text.startswith('*/', i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth:
                return '<invalid-expression>'
        elif text[i] == "'":
            start = i
            i += 1
            while i < len(text):
                if text[i] == "'":
                    if i + 1 < len(text) and text[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            else:
                return '<invalid-expression>'
            if tokens and tokens[-1].startswith("'"):
                tokens.append('<separator>')
            tokens.append(text[start:i])
        else:
            word = EXPR_WORD.match(text, i)
            if word:
                if tokens and EXPR_WORD.fullmatch(tokens[-1]):
                    tokens.append('<separator>')
                tokens.append(word.group().lower())
                i += len(word.group())
            else:
                if not text[i].isspace():
                    tokens.append(text[i].lower())
                i += 1
    while len(tokens) >= 2 and tokens[0] == '(' and tokens[-1] == ')':
        depth = 0
        for index, token in enumerate(tokens):
            if token == '(':
                depth += 1
            elif token == ')':
                depth -= 1
                if depth == 0:
                    break
        if depth != 0 or index != len(tokens) - 1:
            break
        tokens = tokens[1:-1]
    return ''.join(tokens)


TRUE_EXPRS = frozenset(["true", "1=1", "'a'='a'"])


def looks_true(expr):
    # type: (str) -> bool
    normalized = normalize_expr(expr)
    if normalized in TRUE_EXPRS:
        return True
    pair = re.fullmatch(r"('(?:''|[^'])*')=('(?:''|[^'])*')", normalized)
    return bool(pair and pair.group(1) == pair.group(2))


QUOTED_IDENT = re.compile(r'("(?:[^"]|"")*")')


def normalize_arglist(raw):
    # type: (str) -> str
    # Grill Q7: collapse whitespace and lowercase; do not invent a type parser.
    # Only unquoted text folds: PostgreSQL keeps case and spacing inside
    # double-quoted identifiers, so f("A") and f("a") are distinct overloads.
    # Quoted names stay quoted: "integer" may be a custom type distinct from
    # the built-in integer alias, so unquoting could merge separate overloads.
    # Spelling the same type both ways only risks an extra (safe) finding.
    parts = QUOTED_IDENT.split(raw)
    for index, part in enumerate(parts):
        if index % 2:
            continue
        norm = re.sub(r"\s+", " ", part).lower()
        norm = re.sub(r"\s*,\s*", ",", norm)
        norm = re.sub(r"\(\s+", "(", norm)
        norm = re.sub(r"\s+\)", ")", norm)
        parts[index] = norm
    return identity_arglist("".join(parts).strip())


ARG_MODES = frozenset(["in", "out", "inout", "variadic"])
# First words of built-in type names that take more words, mapped to the
# words that may follow. "double precision" is a type; "double integer" is
# an argument named double.
MULTIWORD_TYPES = {
    "double": ("precision",),
    "character": ("varying",),
    "char": ("varying",),
    "national": ("character", "char"),
    "bit": ("varying",),
    "timestamp": ("with", "without"),
    "time": ("with", "without"),
    "interval": ("year", "month", "day", "hour", "minute", "second"),
}


def _split_top(text, sep):
    # type: (str, str) -> List[str]
    # Split on sep (a comma, or None for whitespace) outside double quotes
    # and outside () and [] brackets.
    pieces = []
    current = []
    depth = 0
    quoted = False
    for char in text:
        if quoted:
            current.append(char)
            if char == '"':
                quoted = False
            continue
        if char == '"':
            quoted = True
        elif char in "([":
            depth += 1
        elif char in ")]":
            depth = max(0, depth - 1)
        if depth == 0 and ((sep is None and char.isspace()) or char == sep):
            pieces.append("".join(current))
            current = []
            continue
        current.append(char)
    pieces.append("".join(current))
    return pieces


# DEFAULT at a keyword boundary: DEFAULT 1, DEFAULT(1) and DEFAULT-1 all
# start a default; default_x is an ordinary name.
DEFAULT_KEYWORD = re.compile(r"default(?![a-z0-9_$])")


def _unquoted_find(token, char):
    # type: (str, str) -> int
    # Index of char outside double-quoted identifiers, or -1.
    quoted = False
    for index, current in enumerate(token):
        if current == '"':
            quoted = not quoted
        elif current == char and not quoted:
            return index
    return -1


def _base_word(token):
    # type: (str) -> str
    # The word before any typmod, array or merged ARRAY suffix.
    return re.split(r"[(\[ ]", token, 1)[0]


def _identity_arg(arg):
    # type: (str) -> Optional[str]
    tokens = [token for token in _split_top(arg, None) if token]
    # A default (DEFAULT expr or = expr) is not part of the signature.
    # Only an unquoted = starts one: public."x=a" is a type name.
    for index, token in enumerate(tokens):
        if DEFAULT_KEYWORD.match(token):
            tokens = tokens[:index]
            break
        equals = _unquoted_find(token, "=")
        if equals >= 0:
            tokens = tokens[:index] + [token[:equals]]
            tokens = [item for item in tokens if item]
            break
    # A qualified name may have spaces around its dot: s1 . t is s1.t.
    joined = []  # type: List[str]
    for token in tokens:
        if joined and (token.startswith(".") or joined[-1].endswith(".")):
            joined[-1] = joined[-1] + token
        else:
            joined.append(token)
    tokens = joined
    # Array, typmod and %TYPE suffixes written apart belong to the type.
    merged = []  # type: List[str]
    for token in tokens:
        if merged and (token[0] in "([%" or token == "array" or token.startswith("array[")):
            merged[-1] = merged[-1] + ("" if token[0] in "([%" else " ") + token
        else:
            merged.append(token)
    tokens = merged
    mode = ""
    if tokens and tokens[0] in ARG_MODES and len(tokens) > 1:
        mode, tokens = tokens[0], tokens[1:]
    elif len(tokens) > 2 and tokens[1] in ARG_MODES:
        mode, tokens = tokens[1], tokens[2:]
    if mode == "out":
        # OUT arguments are not part of a function's identity.
        return None
    if len(tokens) > 1:
        # Compare base words: a typmod or array suffix may be attached to
        # either word, as in character varying(10) or double precision[].
        follows = MULTIWORD_TYPES.get(_base_word(tokens[0]), ())
        if _base_word(tokens[1]) not in follows:
            tokens = tokens[1:]
    return " ".join(tokens)


def identity_arglist(norm):
    # type: (str) -> str
    # Reduce a normalized "(...)" argument list to PostgreSQL identity
    # argument types, so f(x integer default 1) and f(integer) match:
    # drop argument names, modes, defaults and OUT arguments. Unknown
    # shapes keep their text, which only risks an extra (safe) finding.
    if not (norm.startswith("(") and norm.endswith(")")):
        return norm
    inner = norm[1:-1].strip()
    if not inner:
        return "()"
    types = []
    for arg in _split_top(inner, ","):
        arg = arg.strip()
        if not arg:
            return norm
        identity = _identity_arg(arg)
        if identity is not None:
            types.append(identity)
    return "(" + ",".join(types) + ")"


def parse_arglist(blanked, i):
    # type: (str, int) -> Optional[Tuple[Optional[str], int]]
    i = skip_ws(blanked, i)
    if i >= len(blanked) or blanked[i] != "(":
        return (None, i)
    depth = 0
    j = i
    n = len(blanked)
    while j < n:
        if blanked[j] == '"':
            j += 1
            while j < n:
                if blanked[j] == '"':
                    if j + 1 < n and blanked[j + 1] == '"':
                        j += 2
                        continue
                    break
                j += 1
            if j == n:
                return None
        elif blanked[j] == "(":
            depth += 1
        elif blanked[j] == ")":
            depth -= 1
            if depth == 0:
                raw = blanked[i:j + 1]
                return (normalize_arglist(raw), j + 1)
        j += 1
    return None


def parse_priv_list(blanked, i):
    # type: (str, int) -> Optional[Tuple[List[str], List[str], dict, int]]
    privs = []
    unscoped = []
    columns = {}
    i = skip_ws(blanked, i)
    while True:
        nxt = match_keyword(blanked, i, "all")
        if nxt is not None:
            after = match_keyword(blanked, nxt, "privileges")
            if after is not None:
                nxt = after
            privs.append("ALL")
            unscoped.append("ALL")
            i = nxt
        else:
            found = None
            for word in ("insert", "update", "delete", "truncate", "select", "references", "trigger", "execute"):
                nxt = match_keyword(blanked, i, word)
                if nxt is not None:
                    found = word.upper()
                    i = nxt
                    break
            if found is None:
                return None
            privs.append(found)
            i = skip_ws(blanked, i)
            if i < len(blanked) and blanked[i] == "(":
                if found not in ("SELECT", "INSERT", "UPDATE", "REFERENCES"):
                    return None
                i += 1
                scoped = columns.setdefault(found, set())
                while True:
                    column = parse_ident(blanked, i)
                    if column is None:
                        return None
                    name, i = column
                    scoped.add(name)
                    i = skip_ws(blanked, i)
                    if i < len(blanked) and blanked[i] == ",":
                        i += 1
                        continue
                    if i >= len(blanked) or blanked[i] != ")":
                        return None
                    i += 1
                    break
            else:
                unscoped.append(found)
        i = skip_ws(blanked, i)
        if i < len(blanked) and blanked[i] == ",":
            i += 1
            continue
        break
    return (privs, unscoped, columns, i)


def parse_role_list(blanked, i, allow_group=False):
    # type: (str, int, bool) -> Optional[Tuple[List[str], int]]
    roles = []
    while True:
        i = skip_ws(blanked, i)
        group = match_keyword(blanked, i, 'group') if allow_group else None
        if group is not None:
            i = skip_ws(blanked, group)
        nxt = match_keyword(blanked, i, "public")
        if nxt is not None:
            roles.append("PUBLIC")
            i = nxt
        else:
            ident = parse_ident(blanked, i)
            if ident is None:
                return None
            name, i = ident
            if name == "__other_schema__":
                return None
            if name in ("anon", "authenticated", "postgres", "public"):
                roles.append("PUBLIC" if name == "public" else name)
            else:
                roles.append("__other__")
        i = skip_ws(blanked, i)
        if i < len(blanked) and blanked[i] == ",":
            i += 1
            continue
        break
    return (roles, i)


WRITE_PRIVS = frozenset(["INSERT", "UPDATE", "DELETE", "TRUNCATE", "ALL"])


def function_path_change(options):
    # type: (str) -> Optional[bool]
    """Return the final function-local search_path action, if present."""
    # Preserve the exact quoted parameter name while masking other identifiers.
    options = re.sub(r'(?i)(?<![A-Za-z0-9_$])(set|reset)(\s+)"search_path"',
                     lambda match: match.group(1) + match.group(2) + ' search_path ', options)
    options = re.sub(r'"(?:""|[^"])*"', lambda match: ' ' * len(match.group()), options)
    actions = re.finditer(
        r'(?<![A-Za-z0-9_$])(?:reset\s+(?:search_path|all)|set\s+search_path\s*(?:(?:=|to)\s*(?:default\b)?|from\s+current\b))',
        options, re.I,
    )
    result = None
    for action in actions:
        text = action.group().lower()
        result = not (text.startswith('reset') or re.search(r'\bdefault\s*$', text))
    return result


class Statement(object):
    def __init__(self, kind, file_name, line, **fields):
        self.kind = kind
        self.file_name = file_name
        self.line = line
        self.fields = fields

    def __getattr__(self, name):
        if name in self.fields:
            return self.fields[name]
        raise AttributeError(name)


def parse_statement(file_name, line, original, blanked):
    # type: (str, int, str, str) -> Optional[Statement]
    i = skip_ws(blanked, 0)
    if i >= len(blanked):
        return None

    # CREATE [UNLOGGED] TABLE; temporary tables are outside this scope.
    nxt = match_keyword_seq(blanked, i, ("create", "table"))
    if nxt is None:
        nxt = match_keyword_seq(blanked, i, ("create", "unlogged", "table"))
    if nxt is not None:
        after_if = match_keyword_seq(blanked, nxt, ("if", "not", "exists"))
        j = after_if if after_if is not None else nxt
        ident = parse_ident(blanked, j)
        if ident is None:
            return None
        name, j = ident
        if name == "__other_schema__":
            return None
        j2 = skip_ws(blanked, j)
        if j2 >= len(blanked) or blanked[j2] != "(":
            return None
        columns_end = end_table_columns(blanked, j2)
        if columns_end is None or unsupported_table_suffix(blanked, columns_end):
            return None
        return Statement("create_table", file_name, line, name=name, if_not_exists=after_if is not None)

    # DROP TABLE
    nxt = match_keyword_seq(blanked, i, ("drop", "table"))
    if nxt is not None:
        after_if = match_keyword_seq(blanked, nxt, ("if", "exists"))
        j = after_if if after_if is not None else nxt
        # An ONLY modifier is not the table name, as in ALTER TABLE.
        only = match_keyword(blanked, j, "only")
        j = only if only is not None else j
        ident = parse_ident(blanked, j)
        if ident is None:
            return None
        name, j = ident
        if name == "__other_schema__":
            return None
        # Only a single name, optionally followed by CASCADE or RESTRICT,
        # drops a table. Lists and any other trailing text are ignored.
        behavior = match_keyword(blanked, j, "cascade")
        if behavior is None:
            behavior = match_keyword(blanked, j, "restrict")
        if behavior is not None:
            j = behavior
        j = skip_ws(blanked, j)
        if j < len(blanked) and blanked[j] != ";":
            return None
        return Statement("drop_table", file_name, line, name=name)

    # ALTER TABLE ... ENABLE/DISABLE ROW LEVEL SECURITY
    nxt = match_keyword_seq(blanked, i, ("alter", "table"))
    if nxt is not None and match_keyword(blanked, nxt, "all") is None:
        after_if = match_keyword_seq(blanked, nxt, ("if", "exists"))
        j = after_if if after_if is not None else nxt
        only = match_keyword(blanked, j, "only")
        j = only if only is not None else j
        ident = parse_ident(blanked, j)
        if ident is not None:
            name, j = ident
            if name != "__other_schema__":
                j = skip_ws(blanked, j)
                if j < len(blanked) and blanked[j] == "*":
                    j += 1
                rls_enabled = None  # type: Optional[bool]
                for action in _split_top_level_commas(blanked, j):
                    en = match_keyword_seq(action, 0, ("enable", "row", "level", "security"))
                    if en is not None and skip_ws(action, en) == len(action):
                        rls_enabled = True
                        continue
                    dis = match_keyword_seq(action, 0, ("disable", "row", "level", "security"))
                    if dis is not None and skip_ws(action, dis) == len(action):
                        rls_enabled = False
                if rls_enabled is not None:
                    return Statement("rls", file_name, line, name=name, enabled=rls_enabled, if_exists=after_if is not None)

    # CREATE POLICY
    nxt = match_keyword_seq(blanked, i, ("create", "policy"))
    if nxt is not None:
        ident = parse_ident(blanked, nxt)
        if ident is None:
            return None
        pname, j = ident
        on = match_keyword(blanked, j, "on")
        if on is None:
            return None
        tbl = parse_ident(blanked, on)
        if tbl is None or tbl[0] == "__other_schema__":
            return None
        tname, j = tbl
        command = "ALL"
        using = None
        with_check = None
        # AS PERMISSIVE/RESTRICTIVE
        as_kw = match_keyword(blanked, j, "as")
        if as_kw is not None:
            for kind in ("permissive", "restrictive"):
                k2 = match_keyword(blanked, as_kw, kind)
                if k2 is not None:
                    j = k2
                    break
        for_kw = match_keyword(blanked, j, "for")
        if for_kw is not None:
            found = None
            for cmd in ("all", "select", "insert", "update", "delete"):
                k2 = match_keyword(blanked, for_kw, cmd)
                if k2 is not None:
                    found = cmd.upper()
                    j = k2
                    break
            if found is None:
                return None
            command = found
        to_kw = match_keyword(blanked, j, "to")
        if to_kw is not None:
            roles = parse_role_list(blanked, to_kw)
            if roles is None:
                return None
            j = roles[1]
        using_kw = match_keyword(blanked, j, "using")
        if using_kw is not None:
            got = extract_paren(blanked, original, using_kw)
            if got is None:
                return None
            using, j = got
        wc_kw = match_keyword_seq(blanked, j, ("with", "check"))
        if wc_kw is not None:
            got = extract_paren(blanked, original, wc_kw)
            if got is None:
                return None
            with_check, j = got
        return Statement(
            "create_policy", file_name, line,
            policy=pname, table=tname, command=command,
            using=using, with_check=with_check,
        )

    # ALTER POLICY
    nxt = match_keyword_seq(blanked, i, ("alter", "policy"))
    if nxt is not None:
        ident = parse_ident(blanked, nxt)
        if ident is None:
            return None
        pname, j = ident
        on = match_keyword(blanked, j, "on")
        if on is None:
            return None
        tbl = parse_ident(blanked, on)
        if tbl is None or tbl[0] == "__other_schema__":
            return None
        tname, j = tbl
        rename = match_keyword_seq(blanked, j, ("rename", "to"))
        if rename is not None:
            target = parse_ident(blanked, rename)
            if target is None or target[0] == "__other_schema__" or skip_ws(blanked, target[1]) != len(blanked):
                return None
            return Statement("rename_policy", file_name, line, policy=pname, table=tname, new_policy=target[0])
        using = None
        with_check = None
        have_using = False
        have_wc = False
        to_kw = match_keyword(blanked, j, "to")
        if to_kw is not None:
            roles = parse_role_list(blanked, to_kw)
            if roles is None:
                return None
            j = roles[1]
        using_kw = match_keyword(blanked, j, "using")
        if using_kw is not None:
            got = extract_paren(blanked, original, using_kw)
            if got is None:
                return None
            using, j = got
            have_using = True
        wc_kw = match_keyword_seq(blanked, j, ("with", "check"))
        if wc_kw is not None:
            got = extract_paren(blanked, original, wc_kw)
            if got is None:
                return None
            with_check, j = got
            have_wc = True
        return Statement(
            "alter_policy", file_name, line,
            policy=pname, table=tname,
            using=using, with_check=with_check,
            have_using=have_using, have_wc=have_wc,
        )

    # DROP POLICY
    nxt = match_keyword_seq(blanked, i, ("drop", "policy"))
    if nxt is not None:
        after_if = match_keyword_seq(blanked, nxt, ("if", "exists"))
        j = after_if if after_if is not None else nxt
        ident = parse_ident(blanked, j)
        if ident is None:
            return None
        pname, j = ident
        on = match_keyword(blanked, j, "on")
        if on is None:
            return None
        tbl = parse_ident(blanked, on)
        if tbl is None or tbl[0] == "__other_schema__":
            return None
        tname, j = tbl
        return Statement("drop_policy", file_name, line, policy=pname, table=tname)

    # CREATE [OR REPLACE] FUNCTION
    nxt = match_keyword(blanked, i, "create")
    if nxt is not None:
        or_rep = match_keyword_seq(blanked, nxt, ("or", "replace"))
        j = or_rep if or_rep is not None else nxt
        fn = match_keyword(blanked, j, "function")
        if fn is not None:
            ident = parse_ident(blanked, fn)
            if ident is not None and ident[0] != "__other_schema__":
                name, j = ident
                args = parse_arglist(blanked, j)
                if args is not None:
                    arglist, j = args
                    original_header = blanked[j:]
                    header = original_header
                    header = re.sub(r'"(?:""|[^"])*"', lambda match: ' ' * len(match.group()), header)
                    top_level = []
                    depth = 0
                    for char in header:
                        if char == '(':
                            depth += 1
                            top_level.append(' ')
                        elif char == ')':
                            depth = max(0, depth - 1)
                            top_level.append(' ')
                        else:
                            top_level.append(char if depth == 0 else ' ')
                    # Quoted AS bodies are blanked; SQL-standard bodies follow
                    # RETURN or BEGIN ATOMIC and must not count as options.
                    options = ''.join(top_level)
                    candidates = re.finditer(r"(?<![A-Za-z0-9_$])(?:return|begin\s+atomic)(?![A-Za-z0-9_$])", options, re.I)
                    body = next((item for item in candidates if not re.search(
                        r"(?:=|,|\.|\bto|\breturns|\bsetof|\blanguage|\bsupport|\btype)\s*$", options[:item.start()], re.I)), None)
                    header_part = options[:body.start()] if body else options
                    definer = bool(re.search(r"\bsecurity\s+definer\b", header_part, re.I))
                    path_options = original_header[:body.start()] if body else original_header
                    pinned = function_path_change(path_options) is True
                    return Statement(
                        "create_function", file_name, line,
                        name=name, arglist=arglist, pinned=pinned, definer=definer,
                        replace=or_rep is not None,
                    )

    # DROP FUNCTION
    nxt = match_keyword_seq(blanked, i, ("drop", "function"))
    if nxt is not None:
        after_if = match_keyword_seq(blanked, nxt, ("if", "exists"))
        j = after_if if after_if is not None else nxt
        targets = []
        while True:
            ident = parse_ident(blanked, j)
            if ident is None:
                return None
            name, j = ident
            args = parse_arglist(blanked, j)
            if args is None:
                return None
            arglist, j = args
            if name != "__other_schema__":
                targets.append((name, arglist))
            j = skip_ws(blanked, j)
            if j >= len(blanked) or blanked[j] != ',':
                break
            j += 1
        suffix = match_keyword(blanked, j, 'cascade')
        if suffix is None:
            suffix = match_keyword(blanked, j, 'restrict')
        if skip_ws(blanked, suffix if suffix is not None else j) != len(blanked) or not targets:
            return None
        return Statement("drop_function", file_name, line, targets=targets)

    # ALTER FUNCTION ... SET search_path
    nxt = match_keyword_seq(blanked, i, ("alter", "function"))
    if nxt is not None:
        ident = parse_ident(blanked, nxt)
        if ident is not None and ident[0] != "__other_schema__":
            name, j = ident
            args = parse_arglist(blanked, j)
            arglist = None
            if args is not None and args[0] is not None:
                arglist, j = args
            options = re.sub(r'"(?:""|[^"])*"', lambda match: ' ' * len(match.group()), blanked[j:])
            security = list(re.finditer(r"\bsecurity\s+(definer|invoker)\b", options, re.I))
            definer = (security[-1].group(1).lower() == "definer") if security else None
            pinned = function_path_change(blanked[j:])
            if definer is not None or pinned is not None:
                return Statement("alter_function", file_name, line, name=name, arglist=arglist,
                                 definer=definer, pinned=pinned)

    # GRANT / REVOKE
    is_grant = match_keyword(blanked, i, "grant")
    is_revoke = match_keyword(blanked, i, "revoke")
    if is_grant is not None or is_revoke is not None:
        kind_head = "grant" if is_grant is not None else "revoke"
        j = is_grant if is_grant is not None else is_revoke
        privs_got = parse_priv_list(blanked, j)
        if privs_got is None:
            return None
        privs, unscoped, columns, j = privs_got
        on = match_keyword(blanked, j, "on")
        if on is None:
            return None
        # ON FUNCTION
        fn = match_keyword(blanked, on, "function")
        if fn is not None:
            targets = []
            j = fn
            while True:
                ident = parse_ident(blanked, j)
                if ident is None:
                    return None
                name, j = ident
                args = parse_arglist(blanked, j)
                if args is None:
                    return None
                arglist, j = args
                if name != "__other_schema__":
                    targets.append((name, arglist))
                j = skip_ws(blanked, j)
                if j >= len(blanked) or blanked[j] != ',':
                    break
                j += 1
            prep = match_keyword(blanked, j, "to" if kind_head == "grant" else "from")
            if prep is None:
                return None
            roles_got = parse_role_list(blanked, prep, allow_group=True)
            if roles_got is None:
                return None
            roles, j = roles_got
            exec_priv = ("ALL" in privs) or ("EXECUTE" in privs)
            if not exec_priv or not targets:
                return None
            return Statement(
                kind_head + "_function", file_name, line,
                targets=targets, roles=roles,
            )
        # ON ALL TABLES IN SCHEMA public
        all_tbl = match_keyword_seq(blanked, on, ("all", "tables", "in", "schema"))
        if all_tbl is not None:
            ident = parse_ident(blanked, all_tbl)
            if ident is None:
                return None
            schema, j = ident
            if schema != "public":
                return None
            prep = match_keyword(blanked, j, "to" if kind_head == "grant" else "from")
            if prep is None:
                return None
            roles_got = parse_role_list(blanked, prep, allow_group=True)
            if roles_got is None:
                return None
            roles, j = roles_got
            if not any(p in WRITE_PRIVS for p in privs):
                return None
            return Statement(
                kind_head + "_all_tables", file_name, line,
                privs=privs, roles=roles,
            )
        # ON [TABLE] name
        table_kw = match_keyword(blanked, on, "table")
        j = table_kw if table_kw is not None else on
        ident = parse_ident(blanked, j)
        if ident is None or ident[0] == "__other_schema__":
            return None
        name, j = ident
        j = skip_ws(blanked, j)
        if j < len(blanked) and blanked[j] == ",":
            return None
        prep = match_keyword(blanked, j, "to" if kind_head == "grant" else "from")
        if prep is None:
            return None
        roles_got = parse_role_list(blanked, prep, allow_group=True)
        if roles_got is None:
            return None
        roles, j = roles_got
        if not any(p in WRITE_PRIVS for p in privs):
            return None
        return Statement(
            kind_head + "_table", file_name, line,
            name=name, privs=unscoped, column_privs=columns, roles=roles,
        )

    return None


def statements_from_text(file_name, text):
    # type: (str, str) -> List[Statement]
    blanked = blank_comments_and_strings(text)
    out = []
    line = 1
    last_offset = 0
    for start, orig, blank in split_statements(text, blanked):
        first = skip_ws(blanked, start)
        line += blanked.count("\n", last_offset, first)
        last_offset = first
        stmt = parse_statement(file_name, line, orig, blank)
        if stmt is not None:
            out.append(stmt)
    return out
