//! Round 3, A (review #15333 rows 5 and 6, #15568; review #15564, #15567): the
//! literal data names a Python file opens for reading. Pure text fixtures.
use mw_core::python_hazards::{PythonDataNames, python_data_names};

fn names(source: &str) -> Vec<String> {
    match python_data_names(source) {
        PythonDataNames::Names(names) => names,
        other => panic!("{source:?}: {other:?}"),
    }
}

#[test]
fn a_single_literal_read_names_its_file() {
    for (source, expected) in [
        ("open('/fixture/a/x.txt')\n", "/fixture/a/x.txt"),
        ("open(\"/fixture/a/x.txt\", 'r')\n", "/fixture/a/x.txt"),
        ("open('/fixture/a/x.txt', mode='rb')\n", "/fixture/a/x.txt"),
        ("open('/fixture/a/x.txt', 'r+')\n", "/fixture/a/x.txt"),
        (
            "with open('/fixture/a/x.txt') as f:\n    f.read()\n",
            "/fixture/a/x.txt",
        ),
        (
            "import io\nio.open('/fixture/a/x.txt')\n",
            "/fixture/a/x.txt",
        ),
        (
            "import builtins\nbuiltins.open('/fixture/a/x.txt')\n",
            "/fixture/a/x.txt",
        ),
        (
            "from pathlib import Path\nPath('/fixture/a/x.json').read_text()\n",
            "/fixture/a/x.json",
        ),
        (
            "import pathlib\npathlib.Path('/fixture/a/x.json').read_bytes()\n",
            "/fixture/a/x.json",
        ),
        (
            "from pathlib import Path\np = Path('/fixture/a/x.json')\n",
            "/fixture/a/x.json",
        ),
        ("open(r'/fixture/a/x\\y.txt')\n", "/fixture/a/x\\y.txt"),
        ("open(u'/fixture/a/x.txt')\n", "/fixture/a/x.txt"),
        ("open(\n    '/fixture/a/x.txt',\n)\n", "/fixture/a/x.txt"),
        (
            "open(\n    '/fixture/a/x.txt',\n    encoding='utf-8',\n)\n",
            "/fixture/a/x.txt",
        ),
        (
            "open('/fixture/a/x.txt',\n     mode='r')\n",
            "/fixture/a/x.txt",
        ),
        // A relative name is returned as written; the caller joins it.
        ("open('data/x.txt')\n", "data/x.txt"),
        ("open('x.txt')\n", "x.txt"),
        // A string-content limit leaves the tokens whole (review #15567).
        (
            "print(f'{n} rows')\nopen('/fixture/a/x.txt')\n",
            "/fixture/a/x.txt",
        ),
    ] {
        assert_eq!(names(source), [expected], "{source:?}");
    }
    assert_eq!(
        names("open('/fixture/a/x')\nopen('/fixture/a/x')\nopen('/fixture/a/y')\n"),
        ["/fixture/a/x", "/fixture/a/y"]
    );
}

/// review #15568: anything that changes which file the literal names, and
/// every other spelling that is not one read of one literal, names nothing.
#[test]
fn anything_but_one_literal_read_names_nothing() {
    for source in [
        // Adjacent literals, an operator, a method or a subscript on it.
        "open('/fixture/a/b' 'c')\n",
        "open('/fixture/a/b' + s)\n",
        "open('/fixture/a/%s' % s)\n",
        "open('/fixture/a/{}'.format(s))\n",
        "open('/fixture/a/b'[:-1])\n",
        // An f-string, bytes, a name, a keyword file argument.
        "open(f'/fixture/a/{s}')\n",
        "open(f'/fixture/a/x')\n",
        "open(b'/fixture/a/x')\n",
        "open(rb'/fixture/a/x')\n",
        "open(name)\n",
        "open(file='/fixture/a/x')\n",
        // A mode that writes, appends or creates, or one not written out.
        "open('/fixture/a/x', 'w')\n",
        "open('/fixture/a/x', 'a')\n",
        "open('/fixture/a/x', 'x')\n",
        "open('/fixture/a/x', 'w+')\n",
        "open('/fixture/a/x', mode='wb')\n",
        "open('/fixture/a/x', m)\n",
        // A folder joined, more than one part, a write, a listing.
        "from pathlib import Path\nPath('/fixture/a') / 'x'\n",
        "from pathlib import Path\nPath('/fixture/a', 'x')\n",
        "from pathlib import Path\nPath('/fixture/a/x').write_text('y')\n",
        "from pathlib import Path\nPath('/fixture/a/x').open('w')\n",
        "from pathlib import Path\nPath('/fixture/a').iterdir()\n",
        // Another file than the literal (review #15582).
        "from pathlib import Path\nPath('/fixture/a/x.json').with_suffix('.txt').read_text()\n",
        "from pathlib import Path\nPath('/fixture/a/x.json').with_name('y').read_text()\n",
        "from pathlib import Path\nPath('/fixture/a/x.json').parent\n",
        "from pathlib import Path\nPath('/fixture/a').joinpath('x').read_text()\n",
        // Other callers' `open`.
        "import codecs\ncodecs.open('/fixture/a/x')\n",
        "from codecs import open\nopen('/fixture/a/x')\n",
        "import tarfile\ntarfile.open('/fixture/a/x')\n",
        "import webbrowser\nwebbrowser.open('/fixture/a/x')\n",
        "z.open('/fixture/a/x')\n",
        // Not a call: a comment, a docstring, a plain string.
        "# open('/fixture/a/x')\n",
        "\"\"\"open('/fixture/a/x')\"\"\"\n",
        "x = '/fixture/a/x'\n",
        // Not a file name.
        "open('/fixture/a/')\n",
        "open('~/x')\n",
        "open('')\n",
        "from pathlib import Path\nPath('https://example.test/x')\n",
        "open('/fixture/a/\\nx')\n",
    ] {
        assert_eq!(names(source), Vec::<String>::new(), "{source:?}");
    }
}

/// review #15333 row 5, #15568; review #15567: a file that changes its folder
/// keeps its absolute names and drops the relative ones.
#[test]
fn a_file_that_moves_its_folder_keeps_only_absolute_names() {
    for source in [
        "import os\nos.chdir('/fixture/w')\nopen('/fixture/a/x')\nopen('rel.txt')\n",
        "from os import chdir\nchdir('/fixture/w')\nopen('/fixture/a/x')\nopen('rel.txt')\n",
        "import os\nos.fchdir(3)\nopen('/fixture/a/x')\nopen('rel.txt')\n",
        "import contextlib\nwith contextlib.chdir('/fixture/w'):\n    open('/fixture/a/x')\nopen('rel.txt')\n",
        "import subprocess\nsubprocess.run(['true'], cwd='/fixture/w')\nopen('/fixture/a/x')\nopen('rel.txt')\n",
    ] {
        assert_eq!(
            python_data_names(source),
            PythonDataNames::MovesFolder(vec!["/fixture/a/x".to_string()]),
            "{source:?}"
        );
    }
    // A variable named `cwd` is not a keyword argument, at the start of the
    // file or after another statement.
    for source in [
        "cwd = 1\nif cwd == 2:\n    pass\nopen('rel.txt')\n",
        "import os\ncwd = os.getcwd()\nprint(cwd)\nopen('rel.txt')\n",
    ] {
        assert_eq!(names(source), ["rel.txt"], "{source:?}");
    }
    // A parameter named `cwd` reads as the keyword (the safe side: such a
    // function usually passes it on as `cwd=`).
    assert_eq!(
        python_data_names("def f(cwd=None):\n    return cwd\nopen('rel.txt')\n"),
        PythonDataNames::MovesFolder(Vec::new())
    );
    // A keyword after a line break inside the call still is.
    assert_eq!(
        python_data_names(
            "import subprocess\nsubprocess.run(\n    ['true'],\n    cwd='/fixture/w',\n)\nopen('rel.txt')\n"
        ),
        PythonDataNames::MovesFolder(Vec::new())
    );
    // An `open` whose mode keyword follows a line break.
    assert_eq!(
        names("open('/fixture/a/x',\n     mode='w')\n"),
        Vec::<String>::new()
    );
}

/// review #15567: a file that changes its root, and one the lexer cannot read
/// whole, name nothing.
#[test]
fn a_new_root_or_a_broken_lexer_names_nothing() {
    let many = format!("{}open('/fixture/a/x')\n", "a = 1\n".repeat(1500));
    for source in [
        "import os\nos.chroot('/fixture/j')\nopen('/fixture/a/x')\n".to_string(),
        // An unterminated string.
        "open('/fixture/a/x')\ny = '\n".to_string(),
        // Non-ASCII syntax: an identifier Python may normalize to another.
        "open('/fixture/a/x')\nｃhdir('/fixture/w')\n".to_string(),
        // Unpaired delimiters.
        "open('/fixture/a/x')\nf(\n".to_string(),
        // Past the token cap.
        many,
        // Past the source cap (32 KiB).
        format!("open('/fixture/a/x')\n{}", "#".repeat(33 * 1024)),
    ] {
        assert_eq!(
            python_data_names(&source),
            PythonDataNames::Nothing,
            "{}",
            &source[..source.len().min(60)]
        );
    }
}
