from typing import Dict, List, Optional, Tuple

from .parse import (
    Statement,
    looks_true,
    statements_from_text,
)


CHECKS = (
    "rls-off",
    "policy-true",
    "no-search-path",
    "still-callable",
    "anon-write-grant",
)

TRACKED_ROLES = ("PUBLIC", "anon", "authenticated")
WRITE_ROLES = frozenset(("PUBLIC", "anon"))
WRITE_COMMANDS = frozenset(("INSERT", "UPDATE", "DELETE", "ALL"))
WRITE_PRIVILEGES = frozenset(("INSERT", "UPDATE", "DELETE", "TRUNCATE"))


class Finding(object):
    def __init__(self, check_id, file_name, line, obj):
        # type: (str, str, int, str) -> None
        self.check_id = check_id
        self.file_name = file_name
        self.line = line
        self.obj = obj

    def format(self):
        # type: () -> str
        return "%s %s:%d %s" % (self.check_id, self.file_name, self.line, self.obj)


class PolicyState(object):
    def __init__(self, name, table, file_name, line, command, using, with_check):
        # type: (str, str, str, int, str, Optional[str], Optional[str]) -> None
        self.name = name
        self.table = table
        self.file_name = file_name
        self.line = line
        self.command = command
        self.using = using
        self.with_check = with_check

    def is_true_write(self):
        # type: () -> bool
        if self.command not in WRITE_COMMANDS:
            return False
        if self.using is not None and looks_true(self.using):
            return True
        if self.with_check is not None and looks_true(self.with_check):
            return True
        return False


class TableState(object):
    def __init__(self, name, file_name, line):
        # type: (str, str, int) -> None
        self.name = name
        self.origin_file = file_name
        self.origin_line = line
        self.rls = False
        self.rls_file = file_name
        self.rls_line = line
        self.policies = {}  # type: Dict[str, PolicyState]
        self.write_roles = set()  # type: set
        self.write_privileges = {}  # type: Dict[str, set]
        self.grant_file = file_name
        self.grant_line = line

    def policy_true_hits(self):
        # type: () -> List[PolicyState]
        return [p for p in self.policies.values() if p.is_true_write()]


class FuncState(object):
    def __init__(self, name, arglist, file_name, line, pinned):
        # type: (str, Optional[str], str, int, bool) -> None
        self.name = name
        self.arglist = arglist
        self.origin_file = file_name
        self.origin_line = line
        self.pinned = pinned
        self.pin_file = file_name
        self.pin_line = line
        self.exec_roles = set(TRACKED_ROLES)

    def display(self):
        # type: () -> str
        if not self.arglist or self.arglist == "()":
            return "%s()" % self.name
        return "%s%s" % (self.name, self.arglist)


class World(object):
    def __init__(self):
        # type: () -> None
        self.tables = {}  # type: Dict[str, TableState]
        self.funcs = {}  # type: Dict[Tuple[str, Optional[str]], FuncState]

    def _ensure_table(self, name, file_name, line):
        # type: (str, str, int) -> TableState
        if name not in self.tables:
            self.tables[name] = TableState(name, file_name, line)
        return self.tables[name]

    def _match_funcs(self, name, arglist):
        # type: (str, Optional[str]) -> List[FuncState]
        if arglist is None:
            return [fn for key, fn in list(self.funcs.items()) if key[0] == name]
        key = (name, arglist)
        fn = self.funcs.get(key)
        return [fn] if fn is not None else []

    def _ensure_funcs(self, name, arglist, file_name, line):
        # type: (str, Optional[str], str, int) -> List[FuncState]
        if arglist is None:
            return self._match_funcs(name, None)
        key = (name, arglist)
        if key not in self.funcs:
            self.funcs[key] = FuncState(name, arglist, file_name, line, False)
        return [self.funcs[key]]

    def _drop_funcs(self, name, arglist):
        # type: (str, Optional[str]) -> None
        if arglist is None:
            for key in list(self.funcs.keys()):
                if key[0] == name:
                    del self.funcs[key]
        else:
            self.funcs.pop((name, arglist), None)

    def _add_write_roles(self, tbl, roles, privs, file_name, line):
        # type: (TableState, List[str], str, int) -> None
        added = False
        for role in roles:
            if role in WRITE_ROLES:
                tbl.write_roles.add(role)
                tbl.write_privileges.setdefault(role, set()).update(WRITE_PRIVILEGES if "ALL" in privs else set(privs) & WRITE_PRIVILEGES)
                added = True
        if added:
            tbl.grant_file = file_name
            tbl.grant_line = line

    def _revoke_write_roles(self, tbl, roles, privs):
        # type: (TableState, List[str]) -> None
        for role in roles:
            if role in WRITE_ROLES:
                remaining = tbl.write_privileges.get(role, set())
                remaining.difference_update(WRITE_PRIVILEGES if "ALL" in privs else privs)
                if not remaining:
                    tbl.write_roles.discard(role)

    def apply(self, stmt):
        # type: (Statement) -> None
        kind = stmt.kind
        if kind == "create_table":
            if not stmt.if_not_exists or stmt.name not in self.tables:
                self.tables[stmt.name] = TableState(stmt.name, stmt.file_name, stmt.line)
        elif kind == "drop_table":
            self.tables.pop(stmt.name, None)
        elif kind == "rls":
            tbl = self._ensure_table(stmt.name, stmt.file_name, stmt.line)
            tbl.rls = stmt.enabled
            tbl.rls_file = stmt.file_name
            tbl.rls_line = stmt.line
        elif kind == "create_policy":
            tbl = self._ensure_table(stmt.table, stmt.file_name, stmt.line)
            pname = stmt.policy
            tbl.policies[pname] = PolicyState(
                pname, stmt.table, stmt.file_name, stmt.line,
                stmt.command, stmt.using, stmt.with_check,
            )
        elif kind == "alter_policy":
            tbl = self._ensure_table(stmt.table, stmt.file_name, stmt.line)
            pname = stmt.policy
            if pname not in tbl.policies:
                tbl.policies[pname] = PolicyState(
                    pname, stmt.table, stmt.file_name, stmt.line,
                    "ALL", None, None,
                )
            pol = tbl.policies[pname]
            if stmt.have_using:
                pol.using = stmt.using
            if stmt.have_wc:
                pol.with_check = stmt.with_check
            pol.file_name = stmt.file_name
            pol.line = stmt.line
        elif kind == "drop_policy":
            tbl = self.tables.get(stmt.table)
            if tbl is not None:
                tbl.policies.pop(stmt.policy, None)
        elif kind == "grant_table":
            tbl = self._ensure_table(stmt.name, stmt.file_name, stmt.line)
            self._add_write_roles(tbl, stmt.roles, stmt.privs, stmt.file_name, stmt.line)
        elif kind == "revoke_table":
            tbl = self.tables.get(stmt.name)
            if tbl is not None:
                self._revoke_write_roles(tbl, stmt.roles, stmt.privs)
        elif kind == "grant_all_tables":
            for tbl in self.tables.values():
                self._add_write_roles(tbl, stmt.roles, stmt.privs, stmt.file_name, stmt.line)
        elif kind == "revoke_all_tables":
            for tbl in self.tables.values():
                self._revoke_write_roles(tbl, stmt.roles, stmt.privs)
        elif kind == "create_function":
            key = (stmt.name, stmt.arglist)
            previous = self.funcs.get(key) if stmt.replace else None
            self.funcs[key] = FuncState(
                stmt.name, stmt.arglist, stmt.file_name, stmt.line, stmt.pinned,
            )
            if previous is not None:
                self.funcs[key].exec_roles = set(previous.exec_roles)
        elif kind == "drop_function":
            self._drop_funcs(stmt.name, stmt.arglist)
        elif kind == "alter_function_path":
            for fn in self._match_funcs(stmt.name, stmt.arglist):
                fn.pinned = True
                fn.pin_file = stmt.file_name
                fn.pin_line = stmt.line
        elif kind == "revoke_function":
            for fn in self._match_funcs(stmt.name, stmt.arglist):
                for role in stmt.roles:
                    if role in TRACKED_ROLES:
                        fn.exec_roles.discard(role)
        elif kind == "grant_function":
            for fn in self._match_funcs(stmt.name, stmt.arglist):
                for role in stmt.roles:
                    if role in TRACKED_ROLES:
                        fn.exec_roles.add(role)

    def findings(self):
        # type: () -> List[Finding]
        found = []  # type: List[Finding]
        for name in sorted(self.tables.keys()):
            tbl = self.tables[name]
            if not tbl.rls:
                found.append(Finding("rls-off", tbl.rls_file, tbl.rls_line, tbl.name))
            for pol in tbl.policy_true_hits():
                found.append(Finding("policy-true", pol.file_name, pol.line, tbl.name))
            if tbl.write_roles & WRITE_ROLES:
                found.append(Finding(
                    "anon-write-grant", tbl.grant_file, tbl.grant_line, tbl.name,
                ))
        func_items = sorted(self.funcs.items(), key=lambda kv: (kv[0][0], kv[0][1] or ""))
        for key, fn in func_items:
            if not fn.pinned:
                found.append(Finding("no-search-path", fn.pin_file, fn.pin_line, fn.display()))
            if fn.exec_roles:
                found.append(Finding(
                    "still-callable", fn.origin_file, fn.origin_line, fn.display(),
                ))
        found.sort(key=lambda f: (f.file_name, f.line, CHECKS.index(f.check_id), f.obj))
        return found


def analyze_files(files):
    # type: (List[Tuple[str, str]]) -> List[Finding]
    world = World()
    for file_name, text in files:
        for stmt in statements_from_text(file_name, text):
            world.apply(stmt)
    return world.findings()
