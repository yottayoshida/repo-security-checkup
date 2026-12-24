from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor


def ask_together(paths, ask, refused):
    paths = list(paths)
    problem, answers = ask(paths)
    if not problem:
        return answers, {}
    problem, _ = ask([])
    if problem:
        return {}, dict.fromkeys(paths, problem)
    with ThreadPoolExecutor(4) as pool:
        alone = list(pool.map(lambda path: ask([path]), paths))
    answers = {path: found for _, one in alone for path, found in one.items()}
    return answers, {path: refused for path, (problem, _) in zip(paths, alone) if problem}
