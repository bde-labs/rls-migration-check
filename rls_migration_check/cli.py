import sys
import os
from typing import List, Optional, Sequence, TextIO, Tuple

from .parse import FILE_LIMIT, ParseError
from .rules import analyze_files


USAGE_ERROR = "error: expected one directory argument"


class RealFs(object):
    def exists(self, path):
        # type: (str) -> bool
        return os.path.exists(path)

    def is_dir(self, path):
        # type: (str) -> bool
        return os.path.isdir(path)

    def list_sql(self, path):
        # type: (str) -> List[str]
        names = []  # type: List[str]
        try:
            for name in os.listdir(path):
                if not name.endswith(".sql"):
                    continue
                full = os.path.join(path, name)
                if os.path.isdir(full) or os.path.islink(full):
                    continue
                if not os.path.isfile(full):
                    continue
                names.append(name)
        except OSError as exc:
            raise ParseError("cannot read directory: %s" % exc)
        names.sort()
        return names

    def read_text(self, path):
        # type: (str) -> str
        try:
            with open(path, "rb") as fh:
                data = fh.read(FILE_LIMIT + 1)
        except OSError as exc:
            raise ParseError("cannot read %s: %s" % (os.path.basename(path), exc))
        if len(data) > FILE_LIMIT:
            raise ParseError("%s is larger than 1 MiB" % os.path.basename(path))
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            raise ParseError("%s is not valid UTF-8" % os.path.basename(path))


def main(argv, stdout, stderr, fs=None):
    # type: (Sequence[str], TextIO, TextIO, Optional[object]) -> int
    if fs is None:
        fs = RealFs()
    if len(argv) != 1 or str(argv[0]).startswith("-"):
        stderr.write(USAGE_ERROR + "\n")
        return 2
    target = argv[0]
    if not fs.exists(target) or not fs.is_dir(target):
        stderr.write("error: not a directory: %s\n" % target)
        return 2
    try:
        names = fs.list_sql(target)
        if not names:
            raise ParseError("no .sql files in directory")
        files = []  # type: List[Tuple[str, str]]
        for name in names:
            full = os.path.join(target, name)
            text = fs.read_text(full)
            files.append((name, text))
        findings = analyze_files(files)
    except ParseError as exc:
        stderr.write("error: %s\n" % exc)
        return 2
    for finding in findings:
        stdout.write(finding.format() + "\n")
    stdout.write("summary: %d findings\n" % len(findings))
    return 1 if findings else 0


def main_cli() -> int:
    """Console-script entry point."""
    return main(sys.argv[1:], sys.stdout, sys.stderr)
