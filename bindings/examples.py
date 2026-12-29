"""Runs the examples in README.md. The first one of each language has to say WANTED, and any other one has to say "valid".

python3 examples.py WORK, where WORK is a folder for what is compiled. See test.sh for the environment.
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CRATES = HERE.parent / "crates"
WANTED = "10000 proven\nposition 4321\n"
LIBRARY = os.environ["HAPTERON_LIBRARY"]


def run(*command, cwd=None, **environment):
    command = [str(c) for c in command]
    r = subprocess.run(command, cwd=cwd, env=os.environ | environment, capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"{' '.join(command)}\n{r.stdout}{r.stderr}")
    return r.stdout


def rust(work, source):
    (work / "src").mkdir()
    (work / "src/main.rs").write_text(source)
    paths = {"hapteron": "core", "hapteron-engine": "engine", "hapteron-awslc": "awslc"}
    needs = "\n".join(f'{name} = {{ path = "{CRATES / folder}" }}' for name, folder in paths.items())
    package = '[package]\nname = "example"\nedition = "2024"\n[workspace]\n'
    (work / "Cargo.toml").write_text(f"{package}[dependencies]\n{needs}\n")
    shutil.copyfile(HERE.parent / "Cargo.lock", work / "Cargo.lock")
    return run("cargo", "run", "--release", "--offline", cwd=work)


def cpp(work, source):
    (work / "example.cpp").write_text(source)
    more = ["-framework", "Security", "-framework", "CoreFoundation"] if sys.platform == "darwin" else ["-lpthread", "-ldl"]
    include = ["-I", HERE / "c", "-I", HERE / "cpp"]
    run(os.environ.get("CXX", "c++"), "-std=c++17", *include, "example.cpp", HERE / "lib/libhapteron_c.a", *more, "-o",
        "example", cwd=work)
    return run(work / "example")


def python(work, source):
    (work / "example.py").write_text(source)
    return run(sys.executable, "example.py", cwd=work, PYTHONPATH=str(HERE / "python"))


def java(work, source):
    (work / "Example.java").write_text(source)
    classes = os.environ["HAPTERON_CLASSES"]
    return run(os.environ.get("JAVA", "java"), "--enable-native-access=ALL-UNNAMED", "-cp", classes, "Example.java", cwd=work)


def go(work, source):
    (work / "main.go").write_text(source)
    (work / "go.mod").write_text(
        f"module example\n\ngo 1.24\n\nrequire hapteron v0.0.0\n\nreplace hapteron => \"{HERE / 'go'}\"\n"
    )
    return run("go", "run", ".", cwd=work)


def ts(work, source):
    (work / "example.ts").write_text(source)
    (work / "package.json").write_text('{ "type": "module" }')
    (work / "node_modules").mkdir()
    (work / "node_modules/hapteron").symlink_to(HERE / "typescript")
    return run("node", "example.ts", cwd=work)


def main():
    text = (HERE / "README.md").read_text()
    for language in [rust, cpp, python, java, go, ts]:
        name = language.__name__
        for i, source in enumerate(re.findall(rf"^```{name}\n(.*?)^```$", text, re.S | re.M)):
            work = Path(sys.argv[1]) / f"example-{name}-{i}"
            work.mkdir()
            said = language(work, source)
            if said != ("valid\n" if i else WANTED):
                sys.exit(f"{name}, example {i + 1}: {said}")
    print("the examples of all languages do what README.md says")


if __name__ == "__main__":
    main()
