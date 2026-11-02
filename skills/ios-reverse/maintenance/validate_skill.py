#!/usr/bin/env python3
"""只读检查本技能的入口、本地引用、可达性、独立性和 Python 语法。"""

import ast
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit


def validate(root):
    root = root.resolve()
    errors, links, graph = [], 0, {}
    entry = root / 'SKILL.md'
    if not entry.is_file():
        return ['missing SKILL.md'], 0, 0
    docs = sorted(root.rglob('*.md'))
    for path in root.rglob('*'):
        if path.is_symlink():
            errors.append(f'symbolic link is not self-contained: {path.relative_to(root)}')
    for path in docs:
        text = path.read_text(encoding='utf-8-sig')
        graph[path] = []
        if '\u201c' in text or '\u201d' in text:
            errors.append(f'forbidden quotation character: {path.name}')
        if re.search(r'(?:(?<![A-Za-z])[A-Za-z]:[\\/]|file://|\.\./\.\./\.\./)', text):
            errors.append(f'nonportable path: {path.name}')
        fences = [line.strip() for line in text.splitlines() if line.strip().startswith('```')]
        if len(fences) % 2:
            errors.append(f'unbalanced code fence: {path.name}')
        for raw in re.findall(r'(?<!!)\[[^\]\n]+\]\(([^)\n]+)\)', text):
            url = urlsplit(raw.strip('<>'))
            if url.scheme or url.netloc:
                if url.scheme not in ('https', 'http'):
                    errors.append(f'unsupported external reference: {raw}')
                continue
            target = (path.parent / unquote(url.path)).resolve() if url.path else path
            links += 1
            if not target.is_relative_to(root):
                errors.append(f'reference escapes skill: {path.name} -> {raw}')
            elif not target.is_file():
                errors.append(f'missing reference: {path.name} -> {raw}')
            elif target.suffix == '.md':
                graph[path].append(target)
            if url.fragment:
                errors.append(f'anchor requires explicit checker support: {path.name} -> {raw}')
    text = entry.read_text(encoding='utf-8-sig')
    match = re.match(r'^---\n(.*?)\n---\n', text, re.S)
    if not match:
        errors.append('invalid YAML frontmatter delimiters')
    else:
        fields = dict(re.findall(r'^(name|description):\s*(.+)$', match.group(1), re.M))
        if fields.get('name') != 'ios-reverse' or not fields.get('description'):
            errors.append('missing or invalid name/description')
        if len(fields.get('description', '')) > 1024:
            errors.append('description too long')
    visited, todo = set(), [entry]
    while todo:
        path = todo.pop()
        if path not in visited:
            visited.add(path)
            todo.extend(graph.get(path, []))
    for path in docs:
        # README 面向使用者，仍检查内容和链接，但不要求 Agent 入口引用它。
        if path != root / 'README.md' and path not in visited:
            errors.append(f'unreachable document: {path.relative_to(root)}')
    for path in root.rglob('*.py'):
        try:
            ast.parse(path.read_text(encoding='utf-8-sig'), filename=str(path))
        except SyntaxError as exc:
            errors.append(f'Python syntax error: {path.name}: {exc}')
    return errors, len(docs), links


if __name__ == '__main__':
    issues, count, links = validate(Path(__file__).resolve().parents[1])
    for issue in issues:
        print('ERROR: ' + issue)
    print(f'{count} Markdown documents, {links} local links, {len(issues)} errors')
    sys.exit(bool(issues))
