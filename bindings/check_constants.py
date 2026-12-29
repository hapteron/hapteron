"""Do all languages have the constants of c/hapteron.h? C++ uses the header itself."""

import re
import sys
from pathlib import Path

HERE = Path(__file__).parent
NUMBER = r"(-?(?:0x[0-9A-Fa-f]+|[0-9]+))"
NOT_ELSEWHERE = {"ORDEREVERY", "ORDERANY"}  # most languages say this with a yes or a no


def plain(name):
    return name.replace("_", "").upper()


def group(c_name):
    """HPT_R_REVOKED is REASONREVOKED."""
    name = c_name.removeprefix("HPT_")
    for prefix, kind in [("R_", "REASON"), ("EVENT_", "EVENT")]:
        if name.startswith(prefix):
            return kind + plain(name.removeprefix(prefix))
    if name in {"GRANT", "REVOKE", "REVOKE_ALL", "MESSAGE", "INVITE", "OPEN", "CHECKPOINT", "LIST"}:
        return "KIND" + plain(name)
    return ("ORDER" if name in {"EVERY", "ANY"} else "") + plain(name)


def find(path, kind, pattern=r"\b([A-Z][A-Z0-9_]+) = " + NUMBER, text=None):
    text = (HERE / path).read_text() if text is None else text
    return {kind + plain(n): int(v, 0) for n, v in re.findall(pattern, text)}


def header():
    return {group(n): int(v, 0) for n, v in re.findall(r"\b(HPT_\w+) = " + NUMBER, (HERE / "c/hapteron.h").read_text())}


def python():
    sys.path.insert(0, str(HERE / "python"))
    import hapteron

    kinds = ["GRANT", "REVOKE", "REVOKE_ALL", "MESSAGE", "INVITE", "OPEN", "CHECKPOINT", "LIST"]
    found = {"REASON" + plain(r.name): int(r) for r in hapteron.Reason}
    for name, value in vars(hapteron).items():
        if name.isupper() and isinstance(value, int):
            found[("KIND" if name in kinds else "") + plain(name)] = value
    return found


def go(c):
    """Go takes the values from the header, so only the names matter."""
    text, found = (HERE / "go/hapteron.go").read_text(), {}
    kinds = "Algorithm|Kind|Refused|EventKind|FrameType"
    for name, kind, c_name in re.findall(rf"^\t(\w+) +({kinds}) = C\.(HPT_\w+)$", text, re.M):
        found[("REASON" if kind == "Refused" else "") + plain(name)] = c[group(c_name)]
    return found


def java():
    at = "java/src/hapteron/"
    files = {"Algorithm": "", "Kind": "KIND", "Event": "EVENT", "Refused": "REASON", "Header": "FRAME"}
    return {k: v for name, kind in files.items() for k, v in find(f"{at}{name}.java", kind).items()}


def typescript():
    text = (HERE / "typescript/src/hapteron.ts").read_text()
    found = {}
    kinds = {"Algorithm": "", "Kind": "KIND", "EventKind": "EVENT", "Reason": "REASON", "FrameType": "FRAME"}
    for name, kind in kinds.items():
        block = re.search(rf"export const {name} = \{{(.*?)\n\}} as const", text, re.S)[1]
        found |= find("", kind, r"\b([A-Z][A-Z0-9_]+): " + NUMBER, block)
    return found


def main():
    c = header()
    wanted = {k: v for k, v in c.items() if k not in NOT_ELSEWHERE}
    wrong = []
    for name, found in {"Python": python(), "Go": go(c), "Java": java(), "TypeScript": typescript()}.items():
        for k in wanted.keys() | found.keys():
            if found.get(k) != c.get(k) and not (k in NOT_ELSEWHERE or k in {"EVERY", "ANY"}):
                wrong.append(f"{name}: {k} is {found.get(k)}, but it should be {c.get(k)}")
    print("\n".join(sorted(wrong)) if wrong else f"{len(wanted)} constants are the same in all languages")
    sys.exit(bool(wrong))


if __name__ == "__main__":
    main()
