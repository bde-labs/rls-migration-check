import io
import os
import subprocess
import sys
import unittest
from pathlib import Path

from rls_migration_check.cli import main
from rls_migration_check.parse import FILE_LIMIT


ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"


class MemoryFs(object):
    def __init__(self, exists=True, is_dir=True, listing=None, texts=None, list_error=None, read_error=None):
        self._exists = exists
        self._is_dir = is_dir
        self._listing = listing if listing is not None else []
        self._texts = texts if texts is not None else {}
        self._list_error = list_error
        self._read_error = read_error

    def exists(self, path):
        return self._exists

    def is_dir(self, path):
        return self._is_dir

    def list_sql(self, path):
        if self._list_error:
            from rls_migration_check.parse import ParseError
            raise ParseError(self._list_error)
        return list(self._listing)

    def read_text(self, path):
        if self._read_error:
            from rls_migration_check.parse import ParseError
            raise ParseError(self._read_error)
        name = os.path.basename(path)
        return self._texts[name]


def run(argv, fs=None):
    stdout = io.StringIO()
    stderr = io.StringIO()
    code = main(argv, stdout, stderr, fs=fs)
    return code, stdout.getvalue(), stderr.getvalue()


def run_sample(name):
    return run([str(SAMPLES / name)])


def run_sql(files):
    names = [n for n, _ in files]
    texts = dict(files)
    fs = MemoryFs(listing=names, texts=texts)
    return run(["/migrations"], fs=fs)


class TestSamples(unittest.TestCase):
    def test_drop_function_list_clears_each_tracked_target(self):
        prefix = ('CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$SELECT 1$$; '
                  'CREATE FUNCTION g(int, text) RETURNS int LANGUAGE sql SECURITY DEFINER AS $$SELECT 1$$; ')
        for statement in ('DROP FUNCTION f(), g(int, text);',
                          'DROP FUNCTION IF EXISTS other.ignore("a)b"), f(), g(int, text) CASCADE;',
                          'DROP FUNCTION g(int, text), f() RESTRICT;'):
            with self.subTest(statement=statement):
                self.assertEqual(run_sql([('001.sql', prefix + statement)])[1], 'summary: 0 findings\n')
        self.assertIn('still-callable 001.sql:1 g(int,text)',
                      run_sql([('001.sql', prefix + 'DROP FUNCTION f(), g(,;')])[1])

    def test_quoted_signature_case_is_preserved(self):
        create = ('CREATE FUNCTION f("A") RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 1 $$; '
                  'CREATE FUNCTION f("a") RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 1 $$; ')
        output = run_sql([('001.sql', create + 'REVOKE EXECUTE ON FUNCTION f("a") FROM PUBLIC;')])[1]
        self.assertIn('f("A")', output)
        self.assertNotIn('summary: 0 findings', output)
        self.assertEqual(run_sql([('001.sql', create + 'REVOKE EXECUTE ON FUNCTION f("a"), f("A") FROM PUBLIC;')])[1],
                         'summary: 0 findings\n')
        # A quoted keyword type may be a custom type: f("integer") is not f(integer).
        custom = ('CREATE FUNCTION f("integer") RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 1 $$; '
                  'CREATE FUNCTION f(integer) RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 1 $$; ')
        output = run_sql([('001.sql', custom + 'REVOKE EXECUTE ON FUNCTION f(INTEGER) FROM PUBLIC;')])[1]
        self.assertIn('f("integer")', output)
        self.assertEqual(run_sql([('001.sql', custom + 'REVOKE EXECUTE ON FUNCTION f(integer), f("integer") FROM PUBLIC;')])[1],
                         'summary: 0 findings\n')
        # Spacing inside a quoted identifier is significant too.
        spaced = ('CREATE FUNCTION f("x  y") RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 1 $$; '
                  'REVOKE EXECUTE ON FUNCTION f("x y") FROM PUBLIC;')
        self.assertIn('f("x  y")', run_sql([('001.sql', spaced)])[1])

    def test_named_mode_and_default_arguments_match_identity_signature(self):
        create = ('CREATE FUNCTION f(IN x integer, y text DEFAULT \'a\', OUT z int) RETURNS int '
                  'LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 1 $$; ')
        before = run_sql([('001.sql', create)])[1]
        self.assertIn('still-callable 001.sql:1 f(integer,text)', before)
        for statement in ('REVOKE EXECUTE ON FUNCTION f(integer, text) FROM PUBLIC;',
                          'REVOKE EXECUTE ON FUNCTION f(a integer, b text = \'x\') FROM PUBLIC;',
                          'DROP FUNCTION f(integer, text);',
                          'DROP FUNCTION f(x integer, y text, OUT z int);'):
            with self.subTest(statement=statement):
                self.assertEqual(run_sql([('001.sql', create + statement)])[1], 'summary: 0 findings\n')
        unpinned = ('CREATE FUNCTION g(x double precision, VARIADIC xs text[]) RETURNS int '
                    'LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$; '
                    'REVOKE EXECUTE ON FUNCTION g(double precision, text[]) FROM PUBLIC; ')
        self.assertIn('no-search-path', run_sql([('001.sql', unpinned)])[1])
        self.assertEqual(run_sql([('001.sql', unpinned +
            'ALTER FUNCTION g(double precision, text[]) SET search_path = public;')])[1], 'summary: 0 findings\n')
        # A different overload is still a different signature.
        self.assertIn('still-callable', run_sql([('001.sql', create +
            'REVOKE EXECUTE ON FUNCTION f(bigint, text) FROM PUBLIC;')])[1])

    def test_identity_signature_edge_spellings(self):
        def create(args):
            return ('CREATE FUNCTION f(%s) RETURNS int LANGUAGE sql SECURITY DEFINER '
                    'SET search_path=public AS $$ SELECT 1 $$; ' % args)
        # DEFAULT followed by punctuation still starts a default.
        for args in ('x integer DEFAULT(1)', 'x integer DEFAULT-1', 'x integer default\'1\''):
            with self.subTest(args=args):
                self.assertEqual(run_sql([('001.sql', create(args) +
                    'REVOKE EXECUTE ON FUNCTION f(integer) FROM PUBLIC;')])[1], 'summary: 0 findings\n')
        # A name that only starts with "default" is an argument name.
        self.assertEqual(run_sql([('001.sql', create('default_x integer') +
            'REVOKE EXECUTE ON FUNCTION f(integer) FROM PUBLIC;')])[1], 'summary: 0 findings\n')
        # An = inside a quoted qualified type name is part of the type.
        quoted = create('public."x=a"') + create('public."x=b"')
        output = run_sql([('001.sql', quoted + 'REVOKE EXECUTE ON FUNCTION f(public."x=a") FROM PUBLIC;')])[1]
        self.assertIn('still-callable 001.sql:1 f(public."x=b")', output)
        self.assertNotIn('f(public."x=a")', output)
        self.assertEqual(run_sql([('001.sql', create('y public."x=a" = 1') +
            'REVOKE EXECUTE ON FUNCTION f(public."x=a") FROM PUBLIC;')])[1], 'summary: 0 findings\n')
        # Spaces around a qualifying dot do not make the schema a name.
        self.assertEqual(run_sql([('001.sql', create('x s1 . t') +
            'REVOKE EXECUTE ON FUNCTION f(s1.t) FROM PUBLIC;')])[1], 'summary: 0 findings\n')
        spaced = create('s1 . t') + create('s2 . t')
        output = run_sql([('001.sql', spaced + 'REVOKE EXECUTE ON FUNCTION f(s1.t) FROM PUBLIC;')])[1]
        self.assertIn('still-callable 001.sql:1 f(s2.t)', output)
        self.assertNotIn('f(s1.t)', output)

    def test_multiword_types_with_suffix_on_second_word_keep_first_word(self):
        from rls_migration_check.parse import identity_arglist
        cases = {
            '(character varying(10))': '(character varying(10))',
            '(bit varying(10))': '(bit varying(10))',
            '(char varying (10))': '(char varying(10))',
            '(double precision[])': '(double precision[])',
            '(bit varying(4)[])': '(bit varying(4)[])',
            '(character varying array)': '(character varying array)',
            '(x character varying(10))': '(character varying(10))',
            '(national character(3))': '(national character(3))',
            '(interval second(3))': '(interval second(3))',
            '(x bit varying(10) default null)': '(bit varying(10))',
        }
        for given, expected in cases.items():
            with self.subTest(given=given):
                self.assertEqual(identity_arglist(given), expected)

        def create(args):
            return ('CREATE FUNCTION f(%s) RETURNS int LANGUAGE sql SECURITY DEFINER '
                    'SET search_path=public AS $$ SELECT 1 $$; ' % args)
        both = create('character varying(10)') + create('bit varying(10)')
        output = run_sql([('001.sql', both +
            'REVOKE EXECUTE ON FUNCTION f(character varying(10)) FROM PUBLIC;')])[1]
        self.assertIn('still-callable 001.sql:1 f(bit varying(10))', output)
        self.assertNotIn('f(character varying', output)
        self.assertNotIn('f(varying', output)
        self.assertEqual(run_sql([('001.sql', both +
            'REVOKE EXECUTE ON FUNCTION f(character varying(10)) FROM PUBLIC; '
            'REVOKE EXECUTE ON FUNCTION f(bit varying(10)) FROM PUBLIC;')])[1], 'summary: 0 findings\n')

    def test_multi_function_grants_and_revokes_track_each_signature(self):
        prefix = (
            'CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 1 $$; '
            'CREATE FUNCTION g(int, text) RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 1 $$; '
            'REVOKE EXECUTE ON FUNCTION f(), g(int, text) FROM PUBLIC; '
        )
        self.assertEqual(run_sql([('001.sql', prefix)])[1], 'summary: 0 findings\n')
        grant = 'GRANT EXECUTE ON FUNCTION other.ignore(), f(), g(int, text) TO anon; '
        output = run_sql([('001.sql', prefix + grant)])[1]
        self.assertIn('still-callable 001.sql:1 f()', output)
        self.assertIn('still-callable 001.sql:1 g(int,text)', output)
        self.assertEqual(run_sql([('001.sql', prefix + grant +
            'REVOKE EXECUTE ON FUNCTION f(), other.ignore(), g(int, text) FROM anon;')])[1],
            'summary: 0 findings\n')
        for type_name in ('"odd)type"', '"odd(type"', '"odd""name)"'):
            statement = 'GRANT EXECUTE ON FUNCTION other.ignore({}), f() TO anon;'.format(type_name)
            with self.subTest(type_name=type_name):
                self.assertIn('still-callable 001.sql:1 f()', run_sql([('001.sql', prefix + statement)])[1])

    def test_escape_string_doubled_and_backslash_quotes_hide_fake_rls(self):
        sql = "CREATE TABLE notes(id int); SELECT E'a''b\\'; ALTER TABLE notes ENABLE ROW LEVEL SECURITY; --';"
        self.assertIn('rls-off 001.sql:1 notes', run_sql([('001.sql', sql)])[1])
        sql += ' ALTER TABLE notes ENABLE ROW LEVEL SECURITY;'
        self.assertNotIn('rls-off', run_sql([('001.sql', sql)])[1])

    def test_statement_line_counts_comments_literals_and_crlf(self):
        sql = ("-- header\r\nSELECT E'one\ntwo';\r\n"
               "/* multi\nline */\nCREATE TABLE notes(id int);\n"
               "SELECT $$semi;\ncolon$$;\nALTER TABLE notes DISABLE ROW LEVEL SECURITY;")
        code, out, err = run_sql([('001.sql', sql)])
        self.assertEqual(err, '')
        self.assertEqual(code, 1)
        self.assertIn('rls-off 001.sql:9 notes', out)

    def test_unlogged_tables_are_tracked(self):
        sql = '-- heading\nCREATE UNLOGGED TABLE public.notes (id int);'
        self.assertIn('rls-off 001.sql:2 notes', run_sql([('001.sql', sql)])[1])
        self.assertNotIn('rls-off', run_sql([('001.sql', sql + ' ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;')])[1])
        sql += ' ALTER TABLE notes ENABLE ROW LEVEL SECURITY; CREATE UNLOGGED TABLE IF NOT EXISTS notes(id int);'
        self.assertNotIn('rls-off', run_sql([('001.sql', sql)])[1])

    def test_unlogged_unsupported_table_forms_are_not_tracked(self):
        for sql in ('CREATE TEMP TABLE notes(id int);',
                    'CREATE UNLOGGED TABLE other.notes(id int);',
                    'CREATE UNLOGGED TABLE notes AS SELECT 1;',
                    'CREATE UNLOGGED TABLE notes(id int) INHERITS (parent);'):
            with self.subTest(sql=sql):
                self.assertEqual(run_sql([('001.sql', sql)])[1], 'summary: 0 findings\n')

    def test_create_table_as_and_partition_suffixes_are_not_tracked(self):
        for sql in ('CREATE TABLE copied (id) AS SELECT 1;',
                    'CREATE TABLE copied (id) WITH (fillfactor=90) AS SELECT 1;',
                    'CREATE TABLE events (id int) PARTITION BY RANGE (id);',
                    'CREATE TABLE child (id WITH OPTIONS) PARTITION OF parent FOR VALUES FROM (0) TO (1);',
                    'CREATE TABLE child (id WITH OPTIONS) partition  of parent DEFAULT;',
                    'CREATE TABLE child PARTITION OF parent FOR VALUES FROM (0) TO (1);',
                    'CREATE UNLOGGED TABLE copied (id) AS SELECT 1;'):
            with self.subTest(sql=sql):
                self.assertEqual(run_sql([('001.sql', sql)])[1], 'summary: 0 findings\n')
        for sql in ('CREATE TABLE notes (id int) WITH (fillfactor=90);',
                    'CREATE TABLE notes (id int) TABLESPACE "AS";',
                    'CREATE TABLE notes (id int) TABLESPACE areas;',
                    'CREATE TABLE notes (id int) TABLESPACE inherits;',
                    'CREATE TABLE notes ("PARTITION OF" text);',
                    'CREATE TABLE notes (id int) TABLESPACE "partition of";',
                    'CREATE TABLE notes (id int) /* AS SELECT 1 */;'):
            with self.subTest(sql=sql):
                self.assertIn('rls-off', run_sql([('001.sql', sql)])[1])

    def test_statement_line_skips_leading_comments(self):
        sql = '-- heading\nCREATE TABLE notes(id int);\n/* comment\n  continues */\nCREATE TABLE tasks(id int);'
        code, out, err = run_sql([('001.sql', sql)])
        self.assertEqual(err, '')
        self.assertEqual(code, 1)
        self.assertIn('rls-off 001.sql:2 notes', out)
        self.assertIn('rls-off 001.sql:5 tasks', out)

    def test_inherited_table_is_not_tracked(self):
        sql = 'CREATE TABLE child (id int, label text DEFAULT (\'INHERITS\')) INHERITS (parent);'
        code, out, err = run_sql([('001.sql', sql)])
        self.assertEqual((code, out, err), (0, 'summary: 0 findings\n', ''))

    def test_quoted_column_parentheses_do_not_hide_inherits(self):
        sql = 'CREATE TABLE child ("a)b" text) INHERITS (parent);'
        self.assertEqual(run_sql([('001.sql', sql)])[0], 0)

    def test_comment_markers_in_quoted_identifiers_do_not_hide_table(self):
        for name in ('x--y', 'x/*y', 'x""--y'):
            with self.subTest(name=name):
                sql = 'CREATE TABLE notes ("' + name + '" text\n, id int);'
                self.assertIn('rls-off 001.sql:1 notes', run_sql([('001.sql', sql)])[1])

    def test_semicolon_in_quoted_identifier_does_not_split_statement(self):
        sql = 'CREATE TABLE "note;s" (id int);'
        self.assertIn('rls-off 001.sql:1 note;s', run_sql([('001.sql', sql)])[1])

    def test_dollar_in_renamed_policy_preserves_unsafe_state(self):
        sql = ('CREATE TABLE notes(id int); ALTER TABLE notes ENABLE ROW LEVEL SECURITY; '
               'CREATE POLICY old ON notes USING (true); ALTER POLICY old ON notes RENAME TO new$name; '
               'CREATE POLICY old ON notes USING (false);')
        self.assertIn('policy-true', run_sql([('001.sql', sql)])[1])

    def test_doubled_quotes_in_policy_name_can_be_renamed_and_secured(self):
        sql = ('CREATE TABLE notes(id int); ALTER TABLE notes ENABLE ROW LEVEL SECURITY; '
               'CREATE POLICY "old""name" ON notes USING (true); '
               'ALTER POLICY "old""name" ON notes RENAME TO "new""name"; '
               'ALTER POLICY "new""name" ON notes USING (false);')
        self.assertEqual(run_sql([('001.sql', sql)])[0], 0)

    def test_inherits_in_a_column_name_does_not_hide_table(self):
        sql = 'CREATE TABLE child ("INHERITS" text);'
        self.assertIn('rls-off 001.sql:1 child', run_sql([('001.sql', sql)])[1])

    def test_renamed_policy_can_be_secured_or_dropped(self):
        base = ('CREATE TABLE notes(id int); ALTER TABLE notes ENABLE ROW LEVEL SECURITY; '
                'CREATE POLICY old ON notes USING (true); ALTER POLICY old ON notes RENAME TO new; ')
        for tail in ('ALTER POLICY new ON notes USING (false);', 'DROP POLICY new ON notes;'):
            with self.subTest(tail=tail):
                code, out, err = run_sql([('001.sql', base + tail)])
                self.assertEqual((code, out, err), (0, 'summary: 0 findings\n', ''))

    def test_renamed_unsafe_policy_is_still_reported(self):
        sql = ('CREATE TABLE notes(id int); ALTER TABLE notes ENABLE ROW LEVEL SECURITY; '
               'CREATE POLICY old ON notes USING (true); ALTER POLICY old ON notes RENAME TO new;')
        self.assertIn('policy-true', run_sql([('001.sql', sql)])[1])

    def test_rename_collision_cannot_hide_existing_unsafe_policy(self):
        sql = ('CREATE TABLE notes(id int); ALTER TABLE notes ENABLE ROW LEVEL SECURITY; '
               'CREATE POLICY old ON notes USING (true); CREATE POLICY new ON notes USING (false); '
               'ALTER POLICY old ON notes RENAME TO new; DROP POLICY new ON notes;')
        self.assertIn('policy-true', run_sql([('001.sql', sql)])[1])
    def test_sample_clean_exit_0(self):
        code, out, err = run_sample("clean")
        self.assertEqual(err, "")
        self.assertEqual(out, "summary: 0 findings\n")
        self.assertEqual(code, 0)

    def test_sample_rls_off_exit_1(self):
        code, out, err = run_sample("rls-off")
        self.assertEqual(err, "")
        self.assertEqual(out, "rls-off 001_init.sql:1 notes\nsummary: 1 findings\n")
        self.assertEqual(code, 1)

    def test_sample_policy_true_exit_1(self):
        code, out, err = run_sample("policy-true")
        self.assertEqual(err, "")
        self.assertEqual(out, "policy-true 001_init.sql:5 notes\nsummary: 1 findings\n")
        self.assertEqual(code, 1)

    def test_sample_no_search_path_exit_1(self):
        code, out, err = run_sample("no-search-path")
        self.assertEqual(err, "")
        self.assertEqual(out, "no-search-path 001_init.sql:5 touch_notes()\nsummary: 1 findings\n")
        self.assertEqual(code, 1)

    def test_sample_still_callable_exit_1(self):
        code, out, err = run_sample("still-callable")
        self.assertEqual(err, "")
        self.assertEqual(out, "still-callable 001_init.sql:5 touch_notes()\nsummary: 1 findings\n")
        self.assertEqual(code, 1)

    def test_sample_anon_write_grant_exit_1(self):
        code, out, err = run_sample("anon-write-grant")
        self.assertEqual(err, "")
        self.assertEqual(out, "anon-write-grant 001_init.sql:4 notes\nsummary: 1 findings\n")
        self.assertEqual(code, 1)

    def test_sample_fixed_later_exit_0(self):
        code, out, err = run_sample("fixed-later")
        self.assertEqual(err, "")
        self.assertEqual(out, "summary: 0 findings\n")
        self.assertEqual(code, 0)

    def test_sample_comments_only_exit_0(self):
        code, out, err = run_sample("comments-only")
        self.assertEqual(err, "")
        self.assertEqual(out, "summary: 0 findings\n")
        self.assertEqual(code, 0)


class TestExitTwo(unittest.TestCase):
    def test_missing_argument_exits_two(self):
        code, out, err = run([])
        self.assertEqual(err, "error: expected one directory argument\n")
        self.assertEqual(out, "")
        self.assertEqual(code, 2)

    def test_extra_argument_exits_two(self):
        code, out, err = run(["a", "b"])
        self.assertEqual(err, "error: expected one directory argument\n")
        self.assertEqual(out, "")
        self.assertEqual(code, 2)

    def test_dash_argument_exits_two(self):
        code, out, err = run(["-h"])
        self.assertEqual(err, "error: expected one directory argument\n")
        self.assertEqual(out, "")
        self.assertEqual(code, 2)

    def test_missing_path_exits_two(self):
        fs = MemoryFs(exists=False, is_dir=False)
        code, out, err = run(["/no/such"], fs=fs)
        self.assertEqual(err, "error: not a directory: /no/such\n")
        self.assertEqual(out, "")
        self.assertEqual(code, 2)

    def test_non_directory_exits_two(self):
        fs = MemoryFs(exists=True, is_dir=False)
        code, out, err = run(["/a/file.sql"], fs=fs)
        self.assertEqual(err, "error: not a directory: /a/file.sql\n")
        self.assertEqual(out, "")
        self.assertEqual(code, 2)

    def test_empty_directory_exits_two(self):
        fs = MemoryFs(listing=[], texts={})
        code, out, err = run(["/empty"], fs=fs)
        self.assertEqual(err, "error: no .sql files in directory\n")
        self.assertEqual(out, "")
        self.assertEqual(code, 2)

    def test_oversize_file_exits_two(self):
        fs = MemoryFs(listing=["big.sql"], read_error="big.sql is larger than 1 MiB")
        code, out, err = run(["/migrations"], fs=fs)
        self.assertEqual(err, "error: big.sql is larger than 1 MiB\n")
        self.assertEqual(out, "")
        self.assertEqual(code, 2)
        self.assertEqual(FILE_LIMIT, 1048576)

    def test_real_fs_reads_only_limit_plus_one_bytes(self):
        from unittest.mock import patch
        from rls_migration_check.cli import RealFs
        from rls_migration_check.parse import ParseError

        class LargeFile(object):
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self, size=-1):
                if size < 0:
                    raise AssertionError('unbounded read')
                self.read_size = size
                return b'x' * size
        stream = LargeFile()
        with patch('builtins.open', return_value=stream):
            with self.assertRaisesRegex(ParseError, 'big.sql is larger than 1 MiB'):
                RealFs().read_text('/migrations/big.sql')
        self.assertEqual(stream.read_size, FILE_LIMIT + 1)

    def test_real_fs_enforces_byte_limit_before_utf8_decode(self):
        import tempfile
        from rls_migration_check.cli import RealFs
        from rls_migration_check.parse import ParseError
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'a.sql')
            for data, message in ((b'x' * FILE_LIMIT, None),
                                  (b'x' * FILE_LIMIT + b'x', 'larger than 1 MiB'),
                                  (b'x' * FILE_LIMIT + b'\xff', 'larger than 1 MiB'),
                                  (b'\xff', 'not valid UTF-8')):
                with self.subTest(size=len(data), message=message):
                    with open(path, 'wb') as fh:
                        fh.write(data)
                    if message is None:
                        self.assertEqual(len(RealFs().read_text(path)), FILE_LIMIT)
                    else:
                        with self.assertRaisesRegex(ParseError, message):
                            RealFs().read_text(path)

    def test_non_utf8_file_exits_two(self):
        fs = MemoryFs(listing=["bad.sql"], read_error="bad.sql is not valid UTF-8")
        code, out, err = run(["/migrations"], fs=fs)
        self.assertEqual(err, "error: bad.sql is not valid UTF-8\n")
        self.assertEqual(out, "")
        self.assertEqual(code, 2)


class TestExpressionsAndGrants(unittest.TestCase):
    def test_group_grantee_grants_and_revokes(self):
        header = self._header()
        for clause in ('GRANT INSERT ON notes TO GROUP anon;',
                       'GRANT INSERT ON notes TO GROUP other, GROUP anon;',
                       'GRANT INSERT ON ALL TABLES IN SCHEMA public TO GROUP anon;'):
            with self.subTest(clause=clause):
                self.assertIn('anon-write-grant', run_sql([('001.sql', header + clause)])[1])
        self.assertNotIn('anon-write-grant', run_sql([('001.sql', header +
            'GRANT INSERT ON notes TO GROUP anon; REVOKE INSERT ON notes FROM GROUP anon;')])[1])
        function = ('CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 1 $$; '
                    'REVOKE ALL ON FUNCTION f() FROM PUBLIC; GRANT EXECUTE ON FUNCTION f() TO GROUP anon;')
        self.assertIn('still-callable', run_sql([('001.sql', function)])[1])
        self.assertNotIn('still-callable', run_sql([('001.sql', function +
            ' REVOKE EXECUTE ON FUNCTION f() FROM GROUP anon;')])[1])

    def test_alter_function_security_modes_and_existing_grants(self):
        sql = ('CREATE FUNCTION f() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$; '
               'REVOKE EXECUTE ON FUNCTION f() FROM PUBLIC; '
               'GRANT EXECUTE ON FUNCTION f() TO anon; '
               'ALTER FUNCTION f() SECURITY DEFINER;')
        output = run_sql([('001.sql', sql)])[1]
        self.assertIn('no-search-path', output)
        self.assertIn('still-callable', output)
        output = run_sql([('001.sql', sql + ' ALTER FUNCTION f() SECURITY INVOKER;')])[1]
        self.assertNotIn('no-search-path', output)
        self.assertNotIn('still-callable', output)

    def test_search_path_reset_and_default_remove_pin(self):
        prefix = 'CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 1 $$; '
        for operation in ('RESET search_path', 'RESET "search_path"', 'RESET ALL', 'SET search_path TO DEFAULT', 'SET search_path = DEFAULT'):
            with self.subTest(operation=operation):
                self.assertIn('no-search-path', run_sql([('001.sql', prefix + 'ALTER FUNCTION f() ' + operation + ';')])[1])
        self.assertIn('no-search-path', run_sql([('001.sql', 'CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path = DEFAULT AS $$ SELECT 1 $$;')])[1])

    def test_changes_to_preexisting_function_survive_later_security_alter(self):
        sql = ('ALTER FUNCTION f() SET search_path=public; REVOKE EXECUTE ON FUNCTION f() FROM PUBLIC; '
               'ALTER FUNCTION f() SECURITY DEFINER;')
        self.assertEqual(run_sql([('001.sql', sql)])[1], 'summary: 0 findings\n')

    def test_preexisting_function_without_signature_is_tracked(self):
        output = run_sql([('001.sql', 'ALTER FUNCTION f SECURITY DEFINER;')])[1]
        self.assertIn('no-search-path', output)
        self.assertIn('still-callable', output)

    def test_unspecified_signature_grant_is_retained_when_signature_becomes_known(self):
        sql = ('GRANT EXECUTE ON FUNCTION f TO anon; ALTER FUNCTION f() SECURITY DEFINER; '
               'REVOKE EXECUTE ON FUNCTION f() FROM PUBLIC;')
        self.assertIn('still-callable', run_sql([('001.sql', sql)])[1])

    def test_unspecified_signature_revoke_does_not_clear_new_overload_default(self):
        sql = ('REVOKE EXECUTE ON FUNCTION f FROM PUBLIC; '
               'CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 1 $$;')
        self.assertIn('still-callable', run_sql([('001.sql', sql)])[1])

    def test_unspecified_grant_may_apply_to_replaced_function(self):
        sql = ('GRANT EXECUTE ON FUNCTION f TO anon; '
               'CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 1 $$; '
               'REVOKE EXECUTE ON FUNCTION f() FROM PUBLIC;')
        self.assertIn('still-callable', run_sql([('001.sql', sql)])[1])

    def test_unsigned_definer_can_be_changed_or_dropped_by_signature(self):
        prefix = 'ALTER FUNCTION f SECURITY DEFINER; '
        for operation in ('ALTER FUNCTION f() SECURITY INVOKER;', 'DROP FUNCTION f();'):
            with self.subTest(operation=operation):
                output = run_sql([('001.sql', prefix + operation)])[1]
                self.assertNotIn('no-search-path', output)
                self.assertNotIn('still-callable', output)
                self.assertIn('ambiguous-function', output)

    def test_unsigned_definer_replaced_by_invoker_is_ambiguous(self):
        sql = ('ALTER FUNCTION f SECURITY DEFINER; '
               'CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE sql SECURITY INVOKER AS $$ SELECT 1 $$;')
        output = run_sql([('001.sql', sql)])[1]
        self.assertIn('ambiguous-function', output)
        self.assertNotIn('no-search-path', output)
        self.assertNotIn('still-callable', output)

    def test_unsigned_possible_other_overload_is_not_discarded(self):
        sql = ('ALTER FUNCTION f SECURITY DEFINER; '
               'CREATE FUNCTION f(int) RETURNS int LANGUAGE sql AS $$ SELECT 1 $$; DROP FUNCTION f(int);')
        output = run_sql([('001.sql', sql)])[1]
        self.assertIn('ambiguous-function', output)

    def test_unsigned_invoker_converges_overload_security(self):
        sql = ('ALTER FUNCTION f SECURITY DEFINER; ALTER FUNCTION f() SECURITY INVOKER; '
               'ALTER FUNCTION f SECURITY INVOKER;')
        self.assertEqual(run_sql([('001.sql', sql)])[1], 'summary: 0 findings\n')

    def test_unspecified_grant_survives_creating_a_different_overload(self):
        sql = ('GRANT EXECUTE ON FUNCTION f TO anon; '
               'CREATE OR REPLACE FUNCTION f(int) RETURNS int LANGUAGE sql AS $$ SELECT 1 $$; '
               'ALTER FUNCTION f() SECURITY DEFINER; REVOKE EXECUTE ON FUNCTION f() FROM PUBLIC;')
        self.assertIn('still-callable', run_sql([('001.sql', sql)])[1])

    def test_quoted_search_path_is_a_function_setting(self):
        sql = 'CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET "search_path"=public AS $$ SELECT 1 $$;'
        self.assertNotIn('no-search-path', run_sql([('001.sql', sql)])[1])

    def test_replace_definer_with_invoker_clears_findings(self):
        prefix = 'CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$; '
        for mode in ('SECURITY INVOKER', ''):
            with self.subTest(mode=mode):
                sql = prefix + 'CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE sql ' + mode + ' AS $$ SELECT 2 $$;'
                output = run_sql([('001.sql', sql)])[1]
                self.assertNotIn('no-search-path', output)
                self.assertNotIn('still-callable', output)

    def test_default_execute_is_public_only(self):
        sql = 'CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 1 $$; REVOKE EXECUTE ON FUNCTION f() FROM PUBLIC;'
        self.assertNotIn('still-callable', run_sql([('001.sql', sql)])[1])
        self.assertIn('still-callable', run_sql([('001.sql', sql + ' GRANT EXECUTE ON FUNCTION f() TO anon;')])[1])

    def test_create_or_replace_preserves_revoked_execute(self):
        sql = ('CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 1 $$; '
               'REVOKE ALL ON FUNCTION f() FROM PUBLIC, anon, authenticated; '
               'CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 2 $$;')
        self.assertNotIn('still-callable', run_sql([('001.sql', sql)])[1])

    def test_grant_after_revoke_survives_function_replacement(self):
        sql = ('CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 1 $$; '
               'REVOKE ALL ON FUNCTION f() FROM PUBLIC, anon, authenticated; '
               'GRANT EXECUTE ON FUNCTION f() TO anon; '
               'CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path=public AS $$ SELECT 2 $$;')
        self.assertIn('still-callable', run_sql([('001.sql', sql)])[1])

    def test_policy_comments_do_not_hide_true(self):
        sql = self._header() + 'CREATE POLICY p ON notes USING ((true /* nested /* comment */ ) yes */));'
        self.assertIn('policy-true', run_sql([('001.sql', sql)])[1])

    def test_quoted_parentheses_do_not_end_policy_expression(self):
        # A ")" inside a quoted identifier, string, or dollar quote is not the
        # end of USING, so the WITH CHECK (true) after it is still parsed.
        for using in ('"status)"', '"a"")b"', '"(" = ")"', "label = ')'", 'label = $$)$$',
                      'label = $t$)$t$'):
            for verb in ('CREATE POLICY p ON notes', 'ALTER POLICY p ON notes'):
                prefix = 'CREATE POLICY p ON notes USING (false); ' if verb.startswith('ALTER') else ''
                sql = self._header() + prefix + verb + ' USING (' + using + ' = 1) WITH CHECK (true);'
                with self.subTest(sql=sql):
                    self.assertIn('policy-true', run_sql([('001.sql', sql)])[1])
        sql = self._header() + 'CREATE POLICY p ON notes USING ("status)" = 1) WITH CHECK ("x(" = 2);'
        self.assertNotIn('policy-true', run_sql([('001.sql', sql)])[1])

    def test_policy_literal_content_is_preserved(self):
        sql = self._header() + "CREATE POLICY p ON notes USING (' a' = 'a');"
        self.assertNotIn('policy-true', run_sql([('001.sql', sql)])[1])
        sql = self._header() + "CREATE POLICY p ON notes USING ('A' = 'A');"
        self.assertIn('policy-true', run_sql([('001.sql', sql)])[1])

    def test_comment_cannot_join_words_into_true(self):
        from rls_migration_check.parse import looks_true
        self.assertFalse(looks_true('tr/**/ue'))
        self.assertFalse(looks_true("'a'\n'a' = 'a''a'"))

    def test_large_policy_expression_has_bounded_runtime(self):
        program = "from rls_migration_check.parse import looks_true; assert looks_true(' ' * 800000 + 'true')"
        result = subprocess.run([sys.executable, '-B', '-c', program], cwd=str(ROOT), timeout=8, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))

    def test_column_scoped_write_grants_are_reported(self):
        for clause in ('INSERT (content)', 'UPDATE (content, "a)b")',
                       'SELECT (id), INSERT (content), UPDATE (id)'):
            with self.subTest(clause=clause):
                sql = self._header() + 'GRANT ' + clause + ' ON notes TO anon;'
                self.assertIn('anon-write-grant', run_sql([('001.sql', sql)])[1])

    def test_column_revoke_does_not_hide_remaining_write_grants(self):
        for grant, revoke in [('INSERT (id), INSERT (other)', 'INSERT (id)'),
                              ('INSERT', 'INSERT (id)'),
                              ('INSERT (id), UPDATE', 'INSERT (id), UPDATE (id)')]:
            with self.subTest(grant=grant, revoke=revoke):
                sql = self._header() + 'GRANT ' + grant + ' ON notes TO anon; REVOKE ' + revoke + ' ON notes FROM anon;'
                self.assertIn('anon-write-grant', run_sql([('001.sql', sql)])[1])
        sql = self._header() + 'GRANT INSERT (id) ON notes TO anon; REVOKE INSERT ON notes FROM anon;'
        self.assertIn('anon-write-grant', run_sql([('001.sql', sql)])[1])
        sql = self._header() + 'GRANT INSERT (id) ON notes TO anon; REVOKE INSERT (id) ON notes FROM anon;'
        self.assertNotIn('anon-write-grant', run_sql([('001.sql', sql)])[1])
        sql = self._header() + 'GRANT UPDATE ("a)b", "Other") ON notes TO anon; REVOKE UPDATE ("a)b") ON notes FROM anon;'
        self.assertIn('anon-write-grant', run_sql([('001.sql', sql)])[1])

    def test_alter_table_if_exists_with_only_toggles_rls(self):
        for only in ('', 'ONLY '):
            with self.subTest(only=only):
                sql = 'CREATE TABLE notes (id int); ALTER TABLE IF EXISTS ' + only + 'notes ENABLE ROW LEVEL SECURITY;'
                self.assertNotIn('rls-off', run_sql([('001.sql', sql)])[1])
                self.assertIn('rls-off', run_sql([('001.sql', sql + ' ALTER TABLE IF EXISTS ' + only + 'notes DISABLE ROW LEVEL SECURITY;')])[1])

    def test_drop_table_only_modifier_drops_named_table(self):
        base = 'CREATE TABLE "only" (id int); CREATE TABLE notes (id int); '
        for drop in ('DROP TABLE ONLY notes;', 'DROP TABLE IF EXISTS ONLY notes;',
                     'drop table only public.notes cascade;'):
            with self.subTest(drop=drop):
                out = run_sql([('001.sql', base + drop)])[1]
                self.assertNotIn('rls-off 001.sql:1 notes', out)
                self.assertIn('rls-off 001.sql:1 only', out)

    def test_drop_table_with_unknown_trailing_text_keeps_table(self):
        base = 'CREATE TABLE notes (id int); '
        for drop in ('DROP TABLE notes CASCADE;', 'DROP TABLE notes RESTRICT;'):
            with self.subTest(drop=drop):
                self.assertNotIn('rls-off', run_sql([('001.sql', base + drop)])[1])
        for drop in ('DROP TABLE notes, other;', 'DROP TABLE notes junk;'):
            with self.subTest(drop=drop):
                self.assertIn('rls-off', run_sql([('001.sql', base + drop)])[1])

    def test_alter_if_exists_does_not_recreate_dropped_table(self):
        sql = 'CREATE TABLE notes (id int); DROP TABLE notes; ALTER TABLE IF EXISTS notes DISABLE ROW LEVEL SECURITY;'
        self.assertNotIn('rls-off', run_sql([('001.sql', sql)])[1])
        sql += ' CREATE TABLE notes (id int); ALTER TABLE IF EXISTS notes DISABLE ROW LEVEL SECURITY;'
        self.assertIn('rls-off', run_sql([('001.sql', sql)])[1])

    def test_grant_finding_points_to_surviving_grant(self):
        sql = (self._header() + 'GRANT INSERT ON notes TO anon;\n'
               'GRANT UPDATE ON notes TO PUBLIC;\nREVOKE UPDATE ON notes FROM PUBLIC;')
        self.assertIn('anon-write-grant 001.sql:3 notes', run_sql([('001.sql', sql)])[1])
        sql = (self._header() + 'GRANT UPDATE (id) ON notes TO anon;\n'
               'GRANT UPDATE (other) ON notes TO anon;\nREVOKE UPDATE (id) ON notes FROM anon;')
        self.assertIn('anon-write-grant 001.sql:4 notes', run_sql([('001.sql', sql)])[1])
        sql += '\nREVOKE UPDATE (other) ON notes FROM anon;'
        self.assertNotIn('anon-write-grant', run_sql([('001.sql', sql)])[1])

    def test_partial_revoke_keeps_remaining_write_privilege(self):
        sql = self._header() + 'GRANT INSERT, UPDATE ON notes TO anon; REVOKE INSERT ON notes FROM anon;'
        self.assertIn('anon-write-grant', run_sql([('001.sql', sql)])[1])

    def test_partial_schema_revoke_keeps_remaining_write_privilege(self):
        sql = self._header() + 'GRANT INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO anon; REVOKE INSERT ON ALL TABLES IN SCHEMA public FROM anon;'
        self.assertIn('anon-write-grant', run_sql([('001.sql', sql)])[1])

    def test_definer_options_after_body_are_detected(self):
        sql = 'CREATE FUNCTION f() RETURNS int AS $$ SELECT 1; $$ LANGUAGE sql SECURITY DEFINER;'
        output = run_sql([('001.sql', sql)])[1]
        self.assertIn('no-search-path', output)
        self.assertIn('still-callable', output)

    def test_trailing_search_path_is_detected(self):
        sql = 'CREATE FUNCTION f() RETURNS int AS $$ SELECT 1; $$ LANGUAGE sql SECURITY DEFINER SET search_path = public;'
        self.assertNotIn('no-search-path', run_sql([('001.sql', sql)])[1])

    def test_sql_body_does_not_fake_search_path_option(self):
        sql = 'CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER RETURN (SELECT 1 AS "set search_path");'
        self.assertIn('no-search-path', run_sql([('001.sql', sql)])[1])

    def test_quoted_return_column_does_not_hide_definer(self):
        sql = 'CREATE FUNCTION f() RETURNS TABLE ("return" int) LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;'
        self.assertIn('no-search-path', run_sql([('001.sql', sql)])[1])

    def test_return_in_type_identifier_does_not_hide_definer(self):
        sql = 'CREATE FUNCTION f() RETURNS public.foo$return LANGUAGE sql SECURITY DEFINER AS $$ SELECT NULL; $$;'
        self.assertIn('no-search-path', run_sql([('001.sql', sql)])[1])

    def test_setof_return_type_does_not_hide_definer(self):
        sql = 'CREATE FUNCTION f() RETURNS SETOF return LANGUAGE sql SECURITY DEFINER AS $$ SELECT NULL; $$;'
        self.assertIn('no-search-path', run_sql([('001.sql', sql)])[1])

    def test_return_column_does_not_hide_definer(self):
        sql = 'CREATE FUNCTION f() RETURNS TABLE (return int) LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;'
        self.assertIn('no-search-path', run_sql([('001.sql', sql)])[1])

    def test_return_option_value_does_not_hide_definer(self):
        sql = 'CREATE FUNCTION f() RETURNS int LANGUAGE sql SET search_path = return SECURITY DEFINER AS $$ SELECT 1; $$;'
        self.assertIn('still-callable', run_sql([('001.sql', sql)])[1])

    def test_return_option_value_does_not_hide_later_search_path(self):
        sql = 'CREATE FUNCTION f() RETURNS int LANGUAGE sql SET custom.foo = return SET search_path = public SECURITY DEFINER AS $$ SELECT 1; $$;'
        self.assertNotIn('no-search-path', run_sql([('001.sql', sql)])[1])

    def test_invoker_sql_body_does_not_fake_definer(self):
        sql = 'CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT security definer FROM example; END;'
        output = run_sql([('001.sql', sql)])[1]
        self.assertNotIn('no-search-path', output)
        self.assertNotIn('still-callable', output)

    def test_revoking_invoker_does_not_create_definer(self):
        sql = 'CREATE FUNCTION f() RETURNS int AS $$ SELECT 1; $$ LANGUAGE sql; REVOKE ALL ON FUNCTION f() FROM PUBLIC, anon, authenticated; ALTER FUNCTION f() SET search_path = public;'
        output = run_sql([('001.sql', sql)])[1]
        self.assertNotIn('no-search-path', output)
        self.assertNotIn('still-callable', output)

    def test_create_if_not_exists_keeps_existing_policy(self):
        sql = self._header() + 'CREATE POLICY open ON notes USING (true); CREATE TABLE IF NOT EXISTS notes (id uuid);'
        self.assertIn('policy-true', run_sql([('001.sql', sql)])[1])

    def test_quoted_policies_preserve_case(self):
        sql = self._header() + 'CREATE POLICY "Open" ON notes USING (true); CREATE POLICY "open" ON notes USING (false);'
        self.assertIn('policy-true', run_sql([('001.sql', sql)])[1])

    def _header(self):
        return (
            "CREATE TABLE notes (id uuid PRIMARY KEY);\n"
            "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;\n"
        )

    def test_select_only_true_policy_is_not_reported(self):
        sql = self._header() + "CREATE POLICY open_read ON notes FOR SELECT USING (true);\n"
        code, out, err = run_sql([("001.sql", sql)])
        self.assertEqual(err, "")
        self.assertEqual(out, "summary: 0 findings\n")
        self.assertEqual(code, 0)

    def test_omitted_policy_clauses_deny_and_are_not_reported(self):
        # PostgreSQL stores an omitted USING or WITH CHECK as NULL. A
        # permissive policy with a NULL clause adds no condition, so with no
        # other policy the command is denied (checked on PostgreSQL 16.2).
        for policy in (
            "CREATE POLICY p ON notes;\n",
            "CREATE POLICY p ON notes TO anon;\n",
            "CREATE POLICY p ON notes FOR INSERT TO anon;\n",
            "CREATE POLICY p ON notes FOR UPDATE TO anon;\n",
            "CREATE POLICY p ON notes FOR DELETE TO anon;\n",
        ):
            with self.subTest(policy=policy):
                code, out, err = run_sql([("001.sql", self._header() + policy)])
                self.assertEqual(err, "")
                self.assertEqual(out, "summary: 0 findings\n")
                self.assertEqual(code, 0)

    def test_true_using_without_with_check_is_policy_true(self):
        # An omitted WITH CHECK reuses the USING expression, so a true USING
        # also lets every new row through.
        for command in ("", " FOR ALL", " FOR UPDATE"):
            with self.subTest(command=command):
                sql = self._header() + "CREATE POLICY p ON notes%s USING (true);\n" % command
                code, out, err = run_sql([("001.sql", sql)])
                self.assertEqual(err, "")
                self.assertEqual(out, "policy-true 001.sql:3 notes\nsummary: 1 findings\n")
                self.assertEqual(code, 1)

    def test_select_only_grant_is_not_reported(self):
        sql = self._header() + "GRANT SELECT ON TABLE notes TO anon;\n"
        code, out, err = run_sql([("001.sql", sql)])
        self.assertEqual(err, "")
        self.assertEqual(out, "summary: 0 findings\n")
        self.assertEqual(code, 0)

    def test_one_equals_one_is_policy_true(self):
        sql = self._header() + "CREATE POLICY open_all ON notes USING (1 = 1);\n"
        code, out, err = run_sql([("001.sql", sql)])
        self.assertEqual(err, "")
        self.assertEqual(out, "policy-true 001.sql:3 notes\nsummary: 1 findings\n")
        self.assertEqual(code, 1)

    def test_quoted_a_equals_a_is_policy_true(self):
        sql = self._header() + "CREATE POLICY open_all ON notes USING ('a' = 'a');\n"
        code, out, err = run_sql([("001.sql", sql)])
        self.assertEqual(err, "")
        self.assertEqual(out, "policy-true 001.sql:3 notes\nsummary: 1 findings\n")
        self.assertEqual(code, 1)

    def test_revoke_public_alone_removes_default_execute(self):
        sql = self._header() + (
            "CREATE FUNCTION touch_notes()\n"
            "RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = public\n"
            "AS $$ SELECT 1; $$;\n"
            "REVOKE ALL ON FUNCTION touch_notes() FROM PUBLIC;\n"
        )
        code, out, err = run_sql([("001.sql", sql)])
        self.assertEqual(err, "")
        self.assertEqual(out, "summary: 0 findings\n")
        self.assertEqual(code, 0)

    def test_disable_after_enable_is_rls_off(self):
        sql = (
            "CREATE TABLE notes (id uuid PRIMARY KEY);\n"
            "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;\n"
            "ALTER TABLE notes DISABLE ROW LEVEL SECURITY;\n"
        )
        code, out, err = run_sql([("001.sql", sql)])
        self.assertEqual(err, "")
        self.assertEqual(out, "rls-off 001.sql:3 notes\nsummary: 1 findings\n")
        self.assertEqual(code, 1)

    def test_table_revoke_preserves_column_write_grants(self):
        sql = self._header() + (
            "GRANT UPDATE (body) ON notes TO anon;\n"
            "REVOKE UPDATE ON notes FROM anon;\n"
        )
        code, out, err = run_sql([("001.sql", sql)])
        self.assertEqual(err, "")
        self.assertEqual(out, "anon-write-grant 001.sql:3 notes\nsummary: 1 findings\n")
        self.assertEqual(code, 1)
        sql_all = self._header() + (
            "GRANT UPDATE (body) ON notes TO PUBLIC;\n"
            "REVOKE ALL ON notes FROM PUBLIC;\n"
        )
        code, out, err = run_sql([("001.sql", sql_all)])
        self.assertEqual(err, "")
        self.assertEqual(out, "anon-write-grant 001.sql:3 notes\nsummary: 1 findings\n")
        self.assertEqual(code, 1)
        sql_col_revoke = self._header() + (
            "GRANT UPDATE (body) ON notes TO anon;\n"
            "REVOKE UPDATE (body) ON notes FROM anon;\n"
        )
        code, out, err = run_sql([("001.sql", sql_col_revoke)])
        self.assertEqual(err, "")
        self.assertEqual(out, "summary: 0 findings\n")
        self.assertEqual(code, 0)

    def test_other_schema_create_table_as_and_default_privileges_ignored(self):
        sql = (
            "CREATE TABLE other.hidden (id uuid PRIMARY KEY);\n"
            "CREATE TABLE copied AS SELECT 1 AS id;\n"
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT INSERT ON TABLES TO anon;\n"
            "CREATE TABLE notes (id uuid PRIMARY KEY);\n"
            "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;\n"
        )
        code, out, err = run_sql([("001.sql", sql)])
        self.assertEqual(err, "")
        self.assertEqual(out, "summary: 0 findings\n")
        self.assertEqual(code, 0)

    def test_begin_atomic_function_body_not_split_into_top_level_statements(self):
        sql = (
            "CREATE TABLE notes (id uuid PRIMARY KEY);\n"
            "CREATE FUNCTION public.setup_later(flag boolean) RETURNS int LANGUAGE sql\n"
            "BEGIN ATOMIC\n"
            "  SELECT CASE WHEN flag THEN 1 ELSE 0 END;\n"
            "  ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;\n"
            "  REVOKE ALL ON TABLE public.notes FROM anon;\n"
            "  DROP TABLE public.notes;\n"
            "END;\n"
        )
        code, out, err = run_sql([("001.sql", sql)])
        self.assertEqual(err, "")
        self.assertEqual(code, 1)
        self.assertIn("rls-off", out)
        self.assertIn("notes", out)

        sql_after = sql + "ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;\n"
        code2, out2, err2 = run_sql([("001.sql", sql_after)])
        self.assertEqual(err2, "")
        self.assertEqual(code2, 0)
        self.assertEqual(out2, "summary: 0 findings\n")

    def test_multi_action_alter_table_scans_all_actions_in_order(self):
        sql_disable = (
            "CREATE TABLE notes (id uuid PRIMARY KEY);\n"
            "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;\n"
            "ALTER TABLE notes ADD COLUMN amount numeric(10, 2), DISABLE ROW LEVEL SECURITY;\n"
        )
        code, out, err = run_sql([("001.sql", sql_disable)])
        self.assertEqual(err, "")
        self.assertEqual(code, 1)
        self.assertIn("rls-off", out)

        sql_enable = (
            "CREATE TABLE notes (id uuid PRIMARY KEY);\n"
            "ALTER TABLE notes ADD COLUMN body text, ENABLE ROW LEVEL SECURITY;\n"
        )
        code2, out2, err2 = run_sql([("001.sql", sql_enable)])
        self.assertEqual(err2, "")
        self.assertEqual(code2, 0)
        self.assertEqual(out2, "summary: 0 findings\n")

        sql_toggle = (
            "CREATE TABLE notes (id uuid PRIMARY KEY);\n"
            "ALTER TABLE notes ENABLE ROW LEVEL SECURITY, DISABLE ROW LEVEL SECURITY;\n"
        )
        code3, out3, err3 = run_sql([("001.sql", sql_toggle)])
        self.assertEqual(err3, "")
        self.assertEqual(code3, 1)
        self.assertIn("rls-off", out3)


class TestReadmeLimits(unittest.TestCase):
    def test_readme_names_supported_statements_and_limits(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        for needle in (
            "CREATE TABLE",
            "ALTER TABLE ... ENABLE/DISABLE ROW LEVEL SECURITY",
            "CREATE/ALTER/DROP POLICY",
            "GRANT/REVOKE",
            "CREATE/DROP/ALTER FUNCTION",
            "1 MiB",
            "UTF-8",
            "regular files named *.sql",
            "non-recursive",
            "This reads committed `.sql` text only",
            "It never connects to a database",
            "Changes made in a dashboard and never committed are invisible",
            "A clean result does not prove the live project is safe",
            "supabase db advisors",
            "ALTER DEFAULT PRIVILEGES",
            "auth.role() = 'authenticated'",
            "Nested folders and",
            "symlinked `.sql` files are not read",
            "This is not a first",
            "copies no code from them",
        ):
            self.assertIn(needle, text)


if __name__ == "__main__":
    unittest.main()
