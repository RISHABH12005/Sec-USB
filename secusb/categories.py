"""File categorisation for the user interface.

Categories are a presentation aid only.  They never restrict what can be stored
or encrypted in a vault: any file, including unknown binary formats, can be
imported and exported.  A name without a recognised extension simply falls into
the ``other`` category.
"""

from __future__ import annotations

from pathlib import PurePosixPath

# Display order for category navigation.
CATEGORY_ORDER: tuple[str, ...] = (
    "all",
    "document",
    "spreadsheet",
    "presentation",
    "image",
    "video",
    "audio",
    "archive",
    "code",
    "database",
    "executable",
    "config",
    "other",
)

_LABELS = {
    "all": "All files",
    "document": "Documents",
    "spreadsheet": "Spreadsheets",
    "presentation": "Presentations",
    "image": "Images",
    "video": "Video",
    "audio": "Audio",
    "archive": "Archives",
    "code": "Code",
    "database": "Databases",
    "executable": "Executables",
    "config": "Configuration",
    "other": "Other",
}

_EXTENSIONS: dict[str, frozenset[str]] = {
    "document": frozenset(
        {
            "pdf", "doc", "docx", "txt", "rtf", "odt", "md", "markdown",
            "epub", "mobi", "tex", "pages", "log", "csv_",
        }
    ),
    "spreadsheet": frozenset({"xls", "xlsx", "xlsm", "ods", "csv", "tsv"}),
    "presentation": frozenset({"ppt", "pptx", "odp", "key"}),
    "image": frozenset(
        {
            "png", "jpg", "jpeg", "gif", "bmp", "tif", "tiff", "webp",
            "svg", "ico", "heic", "heif", "avif", "raw", "psd",
        }
    ),
    "video": frozenset(
        {
            "mp4", "mkv", "avi", "mov", "wmv", "flv", "webm", "m4v",
            "mpg", "mpeg", "3gp", "ogv",
        }
    ),
    "audio": frozenset(
        {
            "mp3", "wav", "flac", "ogg", "oga", "opus", "m4a", "aac",
            "wma", "mid", "midi", "aiff", "aif", "alac",
        }
    ),
    "archive": frozenset(
        {
            "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "zst",
            "iso", "cab", "lz", "lzma",
        }
    ),
    "code": frozenset(
        {
            "py", "pyi", "pyw", "c", "h", "cc", "cpp", "cxx", "hpp", "hh",
            "cs", "java", "kt", "kts", "go", "rs", "rb", "php", "pl", "lua",
            "js", "jsx", "tsx", "vue", "svelte", "swift", "m", "mm",
            "scala", "clj", "hs", "ex", "exs", "erl", "sql_", "html", "htm",
            "css", "scss", "sass", "less", "sh", "bash", "zsh", "fish",
            "ps1", "bat", "cmd", "asm", "s", "v", "vhd", "vhdl", "r",
        }
    ),
    "database": frozenset(
        {"db", "sqlite", "sqlite3", "mdb", "accdb", "dbf", "sql", "dump"}
    ),
    "executable": frozenset(
        {
            "exe", "dll", "so", "dylib", "msi", "com", "app", "apk",
            "deb", "rpm", "appimage", "jar", "war", "class", "o", "obj",
            "lib", "a", "pdb",
        }
    ),
    "config": frozenset(
        {
            "ini", "cfg", "conf", "json", "yaml", "yml", "toml", "xml",
            "env", "properties", "reg", "plist", "lock", "gitignore",
            "editorconfig",
        }
    ),
}

# Build a flat extension -> category map once.
_BY_EXTENSION: dict[str, str] = {
    extension: category
    for category, extensions in _EXTENSIONS.items()
    for extension in extensions
}


def extension_of(name: str) -> str:
    """Return the lower-case extension of a vault path, without the dot."""
    return PurePosixPath(name).suffix.lower().lstrip(".")


def categorize(name: str) -> str:
    """Return the display category key for ``name`` (never restricts storage)."""
    return _BY_EXTENSION.get(extension_of(name), "other")


def category_label(key: str) -> str:
    return _LABELS.get(key, _LABELS["other"])


def category_choices() -> list[tuple[str, str]]:
    """Return ``(label, key)`` pairs in display order."""
    return [(category_label(key), key) for key in CATEGORY_ORDER]


def describe(name: str) -> str:
    """A short human label such as ``PDF document`` or ``binary file``."""
    extension = extension_of(name)
    category = categorize(name)
    if extension == "ts":
        return "TS file (TypeScript or MPEG transport stream)"
    if category == "other":
        return "binary file" if extension else "file"
    label = category_label(category).rstrip("s")
    if extension and category not in {"config", "code"}:
        return f"{extension.upper()} {label.lower()}"
    return f"{label} ({extension})" if extension else label
