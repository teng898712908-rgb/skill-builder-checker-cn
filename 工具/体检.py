"""离线检查 Skill 目录或 ZIP，输出中文上架体检报告。"""

from __future__ import annotations

import argparse
import ast
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
import json
import os
import re
import stat
import unicodedata
from urllib.parse import unquote, urlsplit
import zipfile
import zlib


HAN = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\U00020000-\U000323af]")
SKILL_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
CALL_SCENE = re.compile(r"当.{2,160}时|在.{2,160}时|时(?:使用|调用)|适?用于|适合|用来|遇到|需要|想要?|希望|使用场景")
TEXT_SUFFIXES = set("""
    .md .markdown .html .htm .txt .csv .tsv .json .jsonl .yaml .yml .toml
    .ini .cfg .conf .xml .svg .css .sql .rst .env .properties .ipynb
""".split())
SCRIPT_SUFFIXES = set("""
    .py .sh .bash .zsh .fish .ps1 .bat .cmd .command .js .mjs .cjs .ts
    .rb .pl .php .lua .exe .com .jar .appimage .msi .bin .run
""".split())
IGNORED = {".git", "__pycache__", "__MACOSX", ".DS_Store", "Thumbs.db"}
JS_SUFFIXES = (".js", ".mjs", ".cjs", ".ts")
LIBRARY_DIRS = {"运行库", "vendor", "_vendor", "lib"}
EXAMPLE_USER = re.compile(r"[\\/](?:Users|home)[\\/]+(?:deploy|ubuntu|user|username|example|admin|app|www|www-data|git|centos|ec2-user|alice|bob|you|me|demo|test)[\\/]", re.IGNORECASE)
TEMPLATE_DIR = re.compile(r"模板|templates?", re.IGNORECASE)
LOCAL_PATH = re.compile(
    r"(?<![A-Za-z0-9_./-])(?:file://(?:localhost)?)?/(?:Users|home)/[^\s\\/，。；）)\]<>'\x22~]+/"
    r"|(?<![A-Za-z0-9_./-])[A-Za-z]:[\\/]+Users[\\/]+[^\s\\/，。；）)\]<>'\x22~]+[\\/]",
    re.IGNORECASE,
)
JS_IMPORT = re.compile(
    r"""(?<![\w.$])(?:\b(?:require|import)\s*\(\s*|\b(?:import|from)\s+)"""
    r"""(['"])(\.\.?/[^'"\r\n]+)\1"""
)
SECRET = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"
    r"|(?<![\w-])(?:sk-(?:proj-|live-|test-|ant-api\d+-)?[A-Za-z0-9_-]{20,}"
    r"|(?:gh[pousr]_|github_pat_|xox[baprs]-)[A-Za-z0-9_-]{16,}"
    r"|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[0-9A-Za-z_-]{35}"
    r"|(?:sk|rk)_live_[A-Za-z0-9]{16,})",
)
CREDENTIAL = re.compile(
    r"(?<![\w.-])(?:[\w.-]*[_-])?"
    r"(?:api[_-]?key|access[_-]?(?:token|key)|secret(?:[_-]?key)?|client[_-]?secret|"
    r"auth[_-]?token|token|password|passwd|authorization|密钥|密码)"
    r"['\x22]?\s*[:=]\s*(['\x22]?)(?:Bearer[ \t]+)?([A-Za-z0-9+/_=.-]{8,})",
    re.IGNORECASE,
)
PLACEHOLDER = re.compile(
    r"(?:your[-_].*|example(?:[-_].*)?|sample(?:[-_].*)?|demo(?:[-_].*)?|"
    r"changeme|replace[-_].*|placeholder|redacted|xxxxxxxx+)",
    re.IGNORECASE,
)
FENCE = re.compile(r"^ {0,3}(\x60{3,}|~{3,})(.*)$")
INLINE_CODE = re.compile(r"(\x60+).*?\1")
LINK = re.compile(
    r"!?\[[^\]\n]*\]\(\s*(<[^>\n]+>|(?:[^()\s]|\([^()\n]*\))+)"
    r"""(?:[ \t]+['"].*?['"])?\s*\)"""
)
REFERENCE = re.compile(r"^ {0,3}\[(?!\^)([^\]\n]+)\]:[ \t]*(<[^>\n]+>|\S+)", re.MULTILINE)
REFERENCE_USE = re.compile(r"(?<!\\)!?\[([^\]\n]+)\]\[([^\]\n]*)\]")
HEADING = re.compile(r"^ {0,3}#{1,6}[ \t]+(.+?)[ \t]*#*[ \t]*$")
ZIP_READ_ERRORS = (OSError, zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, ValueError, zlib.error)


@dataclass(frozen=True)
class Limits:
    files: int = 200
    file_bytes: int = 512_000
    total_bytes: int = 3_000_000


@dataclass(frozen=True)
class Entry:
    name: str
    size: int
    executable: bool


@dataclass
class Report:
    entries: list[Entry] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    ignored: int = 0
    external_links: int = 0

    def reject(self, where: str, message: str, fix: str) -> None:
        self.errors.append(f"{safe_label(where)} — {message}。修复：{fix}。")

    def remind(self, where: str, message: str, suggestion: str) -> None:
        self.warnings.append(f"{safe_label(where)} — {message}。建议：{suggestion}。")

    def render(self) -> str:
        size = sum(item.size for item in self.entries)
        largest = max((item.size for item in self.entries), default=0)
        lines = [
            f"体检{'未通过' if self.errors else '通过'} · {len(self.errors)} 项错误 · {len(self.warnings)} 项提醒",
            f"文件 {len(self.entries)} 个 · 解压 {size:,} 字节 · 最大单件 {largest:,} 字节",
        ]
        lines.extend(f"错误｜{error}" for error in self.errors)
        lines.extend(f"提醒｜{warning}" for warning in self.warnings)
        if self.ignored:
            lines.append(f"已略过 {self.ignored} 项系统或版本控制缓存。")
        if self.external_links:
            lines.append(f"已识别 {self.external_links} 个外部地址，离线未核对可达性。")
        return "\n".join(lines)


def safe_label(name: str) -> str:
    if LOCAL_PATH.search(name) or has_secret(name):
        return "［敏感位置已隐藏］"
    return "".join(char if char.isprintable() else "�" for char in name)


def has_secret(text: str) -> bool:
    if SECRET.search(text):
        return True
    for match in CREDENTIAL.finditer(text):
        quote, value = match.groups()
        following = text[match.end():match.end() + 1]
        if not quote and following in {"(", "[", "/"}:
            continue
        if not PLACEHOLDER.fullmatch(value):
            return True
    return False


def ignored_name(name: str) -> bool:
    return any(part in IGNORED or part.startswith("._") for part in name.split("/"))


def valid_member(name: str) -> bool:
    return all(
        part not in {"", ".", ".."}
        and not part.endswith((".", " "))
        and not any(char in '\\:<>"|?*' or not char.isprintable() for char in part)
        and not re.fullmatch(r"con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³]", part.split(".", 1)[0], re.I)
        for part in name.split("/")
    )


def scan_directory(root: Path, report: Report, limits: Limits) -> None:
    directories = []

    def walk_error(_error: OSError) -> None:
        report.reject("目录", "部分内容无法枚举", "检查目录读取权限")

    for parent, folders, files in os.walk(root, onerror=walk_error):
        for leaf in sorted(folders + files):
            path = Path(parent) / leaf
            relative = path.relative_to(root).as_posix()
            try:
                info = path.lstat()
            except OSError:
                report.reject(relative, "无法读取文件信息", "检查文件状态和权限")
                if leaf in folders:
                    folders.remove(leaf)
                continue
            if ignored_name(relative):
                report.ignored += 1
            elif not valid_member(relative):
                report.reject(relative, "路径含跨平台不可用的文件名", "改用普通文件名和目录名")
            elif stat.S_ISDIR(info.st_mode):
                directories.append(relative)
                continue
            elif stat.S_ISREG(info.st_mode):
                report.entries.append(Entry(relative, info.st_size, bool(info.st_mode & 0o111)))
            else:
                report.reject(relative, "发现符号链接或特殊文件", "换为实际普通文件")
            if leaf in folders:
                folders.remove(leaf)
        folders.sort()

    scan_contents(report, limits, directories, lambda name: (root / name).open("rb"))


def scan_archive(archive: zipfile.ZipFile, report: Report, limits: Limits) -> None:
    roots = set()
    directories = []
    files = {}
    for info in archive.infolist():
        name = info.orig_filename.removesuffix("/")
        if not valid_member(name):
            report.reject(name, "ZIP 条目路径不安全或不兼容", "使用相对路径并重打包")
            continue
        root, separator, relative = name.partition("/")
        roots.add(root)
        if not info.flag_bits & 0x800 and not name.isascii():
            report.reject("ZIP 文件名", "非 ASCII 条目缺少 UTF-8 标志，名称可能乱码", "用支持 Unicode 的打包工具重建 ZIP")
        if info.flag_bits & 0x1:
            report.reject(name, "ZIP 条目已加密", "制作无需密码即可读的上传包")
        if ignored_name(name):
            report.reject(name, "ZIP 含系统或版本控制缓存", "移出缓存后重新打包")
            continue
        mode = (info.external_attr >> 16) if info.create_system == 3 else 0
        if stat.S_IFMT(mode) not in {0, stat.S_IFREG, stat.S_IFDIR}:
            report.reject(name, "ZIP 含符号链接或特殊文件", "换为实际普通文件后重新打包")
            continue
        if info.is_dir():
            if info.file_size:
                report.reject(name, "ZIP 目录条目含文件数据", "用标准 ZIP 工具重打包")
            if separator:
                directories.append(relative)
            continue
        if not separator:
            report.reject(name, "文件直接位于 ZIP 顶层", "将全部文件放进一个 Skill 目录再压缩")
        report.entries.append(Entry(relative if separator else name, info.file_size, bool(mode & 0o111)))
        files.setdefault(relative if separator else name, info)

    if len(roots) != 1:
        report.reject("ZIP 顶层", f"检测到 {len(roots)} 个顶层名称", "保留一个包含根部 SKILL.md 的顶层目录")
    scan_contents(report, limits, directories, lambda name: archive.open(files[name]))


def check_paths(report: Report, directories: list[str]) -> tuple[set[str], set[str]]:
    files = set()
    folders = set()
    canonical = {}

    def register(name: str, kind: str) -> None:
        key = unicodedata.normalize("NFC", name).casefold()
        original = canonical.setdefault(key, (name, kind))
        if original != (name, kind):
            report.reject(name, "文件路径在大小写或 Unicode 归一化后冲突", "为冲突文件或目录改名")

    for entry in report.entries:
        if entry.name in files:
            report.reject(entry.name, "出现重复文件条目", "保留一份文件并重建 ZIP")
        files.add(entry.name)
        register(entry.name, "文件")
    for path in [*sorted(files), *directories]:
        for parent in PurePosixPath(path).parents:
            if parent != PurePosixPath("."):
                folders.add(parent.as_posix())
    folders.update(directories)
    for folder in sorted(folders):
        register(folder, "目录")
    return files, folders


def scan_contents(
    report: Report,
    limits: Limits,
    directories: list[str],
    opener: Callable[[str], AbstractContextManager],
) -> None:
    files, folders = check_paths(report, directories)
    counts = len(report.entries)
    total = sum(item.size for item in report.entries)
    if counts > limits.files:
        report.reject("文件数", f"{counts} 个，超过 {limits.files} 个", "移除重复素材或拆分 Skill")
    if total > limits.total_bytes:
        report.reject("解压总量", f"{total:,} 字节，超过 {limits.total_bytes:,} 字节", "缩减素材或拆分 Skill")
    skills = sorted(name for name in files if PurePosixPath(name).name.casefold() == "skill.md")
    if skills != ["SKILL.md"]:
        report.reject("SKILL.md", f"共 {len(skills)} 份，位置为 {', '.join(map(safe_label, skills)) or '无'}",
                      "保留一份并准确命名为目录根部的 SKILL.md，示例稿改用其他文件名")

    texts = {}
    scripts = set()
    script_sources = {}
    scanned_bytes = 0
    scanned = set()
    for entry in sorted(report.entries, key=lambda item: item.name):
        path = PurePosixPath(entry.name)
        suffix = path.suffix.lower()
        sensitive_file = path.name.lower() in {"id_rsa", "id_ed25519", ".netrc", ".npmrc", ".pypirc"}
        if path.name.startswith(".env") and (
            path.name == ".env" or path.name.startswith(".env.")
        ) and path.name not in {".env.example", ".env.sample", ".env.template"}:
            sensitive_file = True
        if sensitive_file or LOCAL_PATH.search(entry.name) or has_secret(entry.name):
            report.reject(entry.name, "文件名或文件类型可能暴露凭据或本机位置", "移除私密文件，改用无敏感内容的示例")
        if entry.size > limits.file_bytes:
            report.reject(entry.name, f"单文件 {entry.size:,} 字节，超过 {limits.file_bytes:,} 字节", "压缩、拆分或移出文件")
            continue
        if entry.name in scanned or scanned_bytes + entry.size > limits.total_bytes or len(scanned) >= limits.files:
            continue
        scanned.add(entry.name)
        scanned_bytes += entry.size
        try:
            with opener(entry.name) as stream:
                content = stream.read(entry.size + 1)
            if len(content) != entry.size:
                raise ValueError("文件长度不符")
        except ZIP_READ_ERRORS:
            report.reject(entry.name, "内容无法完整读取或校验失败", "确认读取权限、文件稳定性、ZIP 压缩格式和完整性")
            continue
        if entry.executable or suffix in SCRIPT_SUFFIXES or content.startswith(b"#!"):
            scripts.add(entry.name)
        text = decode_text(content)
        if text is None:
            if suffix in TEXT_SUFFIXES:
                report.reject(entry.name, "无法按支持的文本编码读取", "将文本另存为 UTF-8 后复检")
            continue
        library = any(part.casefold() in LIBRARY_DIRS for part in path.parts[:-1])
        code_file = entry.name in scripts or suffix == ".css"
        for line_number, line in enumerate(text.splitlines(), start=1):
            where = f"{entry.name}:{line_number}"
            found = LOCAL_PATH.search(line)
            if found:
                if library or (code_file and len(line) >= 2_000):
                    report.remind(where, "运行库或压缩资源中疑似有本机绝对路径", "检查是否包含实际用户目录")
                elif EXAMPLE_USER.search(found.group(0)):
                    report.remind(where, "示例用户目录（如 deploy、ubuntu、user）", "确认是文档示例而非真实目录")
                else:
                    report.reject(where, "疑似本机绝对路径", "改用包内相对路径或不含真实目录的占位符")
            if has_secret(line):
                report.reject(where, "疑似密钥或密码，已隐藏原文", "移除凭据，改用环境变量或示例占位符，真实凭据应撤销或轮换")
        if suffix in {".md", ".markdown", ".html", ".htm", ".txt", ".rst"}:
            texts[entry.name] = text
        if suffix == ".py" or suffix in JS_SUFFIXES:
            script_sources[entry.name] = text

    if len(scanned) < len(files):
        report.warnings.append("部分文件超过扫描预算或存在重复条目，修复文件数、体积等问题后再次体检。")
    if "SKILL.md" in texts:
        check_frontmatter(report, texts["SKILL.md"])
    check_links(report, texts, files, folders, scripts - imported_scripts(script_sources, scripts))


def decode_text(raw: bytes) -> str | None:
    try:
        if raw.startswith((b"\xfe\xff", b"\xff\xfe")):
            return raw.decode("utf-16")
        if b"\x00" not in raw:
            return raw.decode("utf-8-sig")
    except UnicodeError:
        pass
    return None


def scalar_value(raw: str, continuation: list[str]) -> str:
    """读取必填字段使用的常见 YAML 标量写法。"""
    if re.fullmatch(r"[>|][+-]?(?:[ \t]+#.*)?", raw):
        return (" " if raw[0] == ">" else "\n").join(part.strip() for part in continuation).strip()
    value = " ".join([raw, *(part.strip() for part in continuation)]).strip()
    if value.startswith("'"):
        matched = re.fullmatch(r"'((?:[^']|'')*)'(?:[ \t]+#.*)?", value)
        if matched:
            return matched[1].replace("''", "'")
    elif value.startswith('"'):
        decoded, end = json.JSONDecoder().raw_decode(value)
        if not value[end:].strip() or value[end:].lstrip().startswith("#"):
            return decoded.strip()
    elif (
        value
        and value[0] not in "[{&*!>|%@#\x60}"
        and value.casefold() not in {"true", "false", "null", "~"}
        and not re.search(r":(?:\s|$)", value)
    ):
        return re.split(r"[ \t]+#", value, maxsplit=1)[0].strip()
    raise ValueError("不是可识别的字符串")


def check_frontmatter(report: Report, text: str) -> None:
    rows = text.splitlines()
    if not rows or rows[0].rstrip() != "---":
        report.reject("SKILL.md", "首行缺少 YAML 头部起始符", "在文件首行写 ---，并用另一行 --- 结束头部")
        return
    end = next((index for index, row in enumerate(rows[1:], 1) if row.rstrip() == "---"), None)
    if end is None:
        report.reject("SKILL.md", "YAML 头部未闭合", "在头部末尾单独一行写 ---")
        return
    fields = {}
    current = None
    for index, row in enumerate(rows[1:end], 2):
        if not row.strip() or row.lstrip().startswith("#"):
            continue
        field_match = re.fullmatch(r"([a-zA-Z][\w-]*):(?:[ \t]+(.*)|$)", row)
        if field_match:
            current, value = field_match.groups()
            if current in fields:
                report.reject(f"SKILL.md:{index}", f"重复字段 {current}", "每个 YAML 字段只保留一次")
            fields[current] = (value or "", [])
        elif row.startswith(" ") and current:
            fields[current][1].append(row)
        else:
            report.reject(f"SKILL.md:{index}", "YAML 顶层行格式不正确", "使用字段名加冒号，续行用空格缩进")

    values = {}
    for field_name in ("name", "description"):
        try:
            values[field_name] = scalar_value(*fields[field_name])
        except (KeyError, ValueError):
            report.reject("SKILL.md", f"{field_name} 缺失或不是可识别的字符串", f"填入单行 {field_name} 字符串")
    name = values.get("name")
    if name is not None and (not SKILL_NAME.fullmatch(name) or len(name) > 64 or name.isdecimal()):
        report.reject("SKILL.md", "name 格式不正确", "使用 1–64 个小写英文字母、数字和单个中间连字符")
    description = values.get("description")
    if description is not None:
        if not 1 <= len(description) <= 1024 or "<" in description or ">" in description:
            report.reject("SKILL.md", "description 应为 1–1024 字符且不含尖括号", "删减说明，保留结果和触发场景")
        if not HAN.search(description) or not CALL_SCENE.search(description):
            report.reject("SKILL.md", "description 未识别到中文调用场景", "补一句「当用户……时使用」，写明具体任务")


class Markup(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[int, str]] = []
        self.anchors: set[str] = set()
        self.undefined_refs: list[int] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for key, value in attrs:
            if not value:
                continue
            if key in {"href", "src", "poster", "action"}:
                self.links.append((self.getpos()[0], value))
            elif key == "id" or (tag == "a" and key == "name"):
                self.anchors.add(value)


def markdown_surface(text: str) -> str:
    lines = []
    fence = None
    for line in text.splitlines():
        match = FENCE.match(line)
        if fence:
            if match and match[1][0] == fence[0] and len(match[1]) >= len(fence) and not match[2].strip():
                fence = None
            lines.append("")
        elif match:
            fence = match[1]
            lines.append("")
        else:
            lines.append(line)
    return re.sub(r"<!--.*?-->", lambda match: "\n" * match[0].count("\n"), "\n".join(lines), flags=re.S)


def read_markup(name: str, text: str) -> Markup:
    markdown = PurePosixPath(name).suffix.lower() in {".md", ".markdown"}
    surface = markdown_surface(text) if markdown else text
    markup = Markup()
    if markdown:
        anchors = set()
        rows = surface.splitlines()
        for number, row in enumerate(rows):
            heading = HEADING.match(row)
            title = heading[1] if heading else ""
            if not title and number and re.fullmatch(r" {0,3}(?:=+|-+)[ \t]*", row):
                title = rows[number - 1].strip()
            if title:
                title = re.sub(r"!?\[([^\]]+)\]\([^)]+\)", r"\1", title)
                title = re.sub(r"<[^>]+>", "", title)
                base = re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-")
                if base:
                    anchor = base
                    index = 1
                    while anchor in anchors:
                        anchor = f"{base}-{index}"
                        index += 1
                    anchors.add(anchor)
        markup.anchors.update(anchors)
        surface = INLINE_CODE.sub("", surface)
        reference_ids = {" ".join(match[1].split()).casefold() for match in REFERENCE.finditer(surface)}
        for number, row in enumerate(surface.splitlines(), 1):
            markup.links.extend((number, match[1].strip("<>")) for match in LINK.finditer(row))
            match = REFERENCE.match(row)
            if match:
                markup.links.append((number, match[2].strip("<>")))
            for reference_use in REFERENCE_USE.finditer(row):
                label = " ".join((reference_use[2] or reference_use[1]).split()).casefold()
                if label not in reference_ids:
                    markup.undefined_refs.append(number)
    markup.feed(surface)
    markup.close()
    return markup


def resolve_relative(current: str, target: str) -> str | None:
    parts = current.split("/")[:-1]
    for segment in target.split("/"):
        if segment in {"", "."}:
            continue
        if segment == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(segment)
    return "/".join(parts)


def python_imports(name: str, text: str, scripts: set[str]) -> set[str]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return set()
    parent = PurePosixPath(name).parent
    imported = set()
    for node in ast.walk(tree):
        bases = (parent, PurePosixPath("."))
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                if node.level > len(parent.parts) + 1:
                    continue
                bases = (PurePosixPath(*parent.parts[:len(parent.parts) - node.level + 1]),)
            prefix = f"{node.module}." if node.module else ""
            modules = [prefix + alias.name for alias in node.names if alias.name != "*"]
            if node.module:
                modules.append(node.module)
        else:
            continue

        for module in modules:
            for base in bases:
                location = base.joinpath(*module.split("."))
                candidates = (location / "__init__.py", location.parent / (location.name + ".py"))
                target = next((path for path in candidates if path.as_posix() in scripts), None)
                if target is not None:
                    imported.add(target.as_posix())
                    imported.update((folder / "__init__.py").as_posix() for folder in location.parents)
                    break
    return imported & scripts


def imported_scripts(sources: dict[str, str], scripts: set[str]) -> set[str]:
    imported = set()
    for name, text in sources.items():
        if name.lower().endswith(".py"):
            dependencies = python_imports(name, text, scripts)
        else:
            dependencies = set()
            for match in JS_IMPORT.finditer(text):
                path = resolve_relative(name, match[2])
                if path is None:
                    continue
                candidates = [path, *(path + suffix for suffix in JS_SUFFIXES),
                              *(f"{path}/index{suffix}" for suffix in JS_SUFFIXES)]
                target = next((item for item in candidates if item in scripts), None)
                if target is not None:
                    dependencies.add(target)
        imported.update(dependencies - {name})
    return imported


def check_links(
    report: Report, texts: dict[str, str], files: set[str], folders: set[str], scripts: set[str]
) -> None:
    if not scripts and not texts:
        return
    parsed = {name: read_markup(name, text) for name, text in texts.items()}
    # 完整文件名也可出现在包根相对路径、文档相对路径或命令示例里。
    documentation = "\n".join(texts.values())
    documented = set()
    for script in scripts:
        basename = re.escape(PurePosixPath(script).name)
        if re.search(rf"(?<![a-zA-Z0-9_.-]){basename}(?![a-zA-Z0-9_.-])", documentation):
            documented.add(script)
    for name, markup in parsed.items():
        for number in markup.undefined_refs:
            report.reject(f"{name}:{number}", "Markdown 引用链接缺少定义", "补上引用定义或改成内联链接")
        template = any(TEMPLATE_DIR.search(part) for part in PurePosixPath(name).parts[:-1])

        for number, target in markup.links:
            where = f"{name}:{number}"
            try:
                url = urlsplit(target.strip())
            except ValueError:
                report.reject(where, "链接格式无法解析", "检查链接的括号、主机名和编码")
                continue
            if url.scheme == "file" or target.startswith("\\"):
                report.reject(where, "链接指向本机文件", "将资源放进包里并使用相对链接")
                continue
            if target.startswith("//") or url.scheme:
                if url.scheme not in {"mailto", "tel", "data", "javascript"}:
                    report.external_links += 1
                continue
            path = unquote(url.path)
            match = name if not path else resolve_relative(name, path)
            if path.startswith("/") or "\\" in path or match is None:
                report.reject(where, "链接指向包外或本机根目录", "将资源放进包里并使用相对链接")
                continue
            if match and match not in files and match not in folders:
                message = f"本地链接目标不存在（{safe_label(path)}）"
                if template:
                    report.remind(where, message + "，模板生成后才成立", "生成后复查目标文件")
                else:
                    report.reject(where, message, "补齐目标或修正路径和大小写")
                continue
            if url.fragment and match in parsed and unquote(url.fragment) not in parsed[match].anchors:
                if template:
                    report.remind(where, "本地链接的标题或锚点不存在，模板生成后才成立", "生成后复查锚点")
                else:
                    report.reject(where, "本地链接的标题或锚点不存在", "按目标文档标题更新锚点，或去掉失效片段")
                continue
            if match in scripts:
                documented.add(match)

    for script in sorted(scripts - documented):
        report.remind(script, "可执行脚本在说明文档中未被引用", "在 Markdown 或 HTML 里写清用途、输入和运行命令")


def inspect(target: Path, limits: Limits) -> Report:
    report = Report()
    if target.is_dir():
        scan_directory(target, report, limits)
    elif target.is_file() and target.suffix.lower() == ".zip":
        with zipfile.ZipFile(target) as archive:
            scan_archive(archive, report, limits)
    else:
        raise ValueError("请输入存在的 Skill 目录或 .zip 文件")
    return report


def add_limits(parser: argparse.ArgumentParser, defaults: Limits) -> None:
    def positive(raw: str) -> int:
        try:
            value = int(raw)
            if value > 0:
                return value
        except ValueError:
            pass
        raise argparse.ArgumentTypeError("请输入正整数")

    parser.add_argument("--max-files", type=positive, default=defaults.files, help="最多文件数（默认 %(default)s）")
    parser.add_argument("--max-file-bytes", type=positive, default=defaults.file_bytes, help="单文件字节上限（默认 %(default)s）")
    parser.add_argument("--max-total-bytes", type=positive, default=defaults.total_bytes, help="解压总字节上限（默认 %(default)s）")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path, help="待检目录或 ZIP")
    add_limits(parser, Limits())
    args = parser.parse_args()
    try:
        report = inspect(args.target, Limits(args.max_files, args.max_file_bytes, args.max_total_bytes))
    except ZIP_READ_ERRORS:
        print("无法体检：请提供存在且可读的 Skill 目录或完整的 ZIP 文件。")
        return 2
    print(report.render())
    return 1 if report.errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
