"""Record queries for `filecat serve`: filter, sort and page the catalog.

A query is a dict of filters (see FILTERS) plus sort / desc / offset / limit.
The filters mirror the keys `filecat summary` groups by, so drilling into a
summary row lists exactly the records that row counted:

* suffix  -- the agg_suffix key: the record's suffix, "(none)" for no suffix
* mime    -- the agg_mime key: mime, else kind, else "unknown"
* dir     -- the agg_dir key at `depth` (filecat.aggregate.dir_key)
* parent  -- exact parent directory, "" for the root's own children
             (the folder browser; dirs included)
* kind    -- record kind
* q       -- case-insensitive substring of rel_path
* files_only -- what the aggregates sum: kind not a folder or a rollup
                (record.NON_FILE_KINDS) and not unreadable
* unreadable -- only the entries summary counts as unreadable
* errors  -- only records that carry an `errors` entry (dirs included)

`query_documents()` is the in-Python implementation every backend gets
from Backend.query(); SQL backends override it with `sql_where()` and
`sql_order()` so one rule set drives both paths.

`subtree_documents()` / `sql_subtree()` back Backend.subtree(): the child
folders of one directory with the files and bytes beneath each, derived
from file paths so folders show up (with WinDirStat-style totals) even
before a scan has written their dir records.

`size_rows()` / `sql_sizes()` back Backend.sizes(): path, size, suffix and
type of every readable file beneath a folder, for the treemap (treemap.py).
"""
from __future__ import annotations

from typing import Any, Callable, Iterable, Iterator

from .aggregate import dir_key
from .record import NON_FILE_KINDS

FILTERS = ("root", "kind", "suffix", "mime", "dir", "parent", "q", "files_only", "unreadable", "errors")
SORTS = ("size", "name", "rel_path", "mtime_ns", "kind", "suffix")
DEFAULT_LIMIT = 100
MAX_LIMIT = 1000

Query = dict[str, Any]


def normalize(raw: dict[str, Any]) -> Query:
    """Clean a query from the web layer: drop empty values, clamp paging."""
    # parent="" is meaningful (the root's own children); other empty values are unset
    q: Query = {k: raw[k] for k in FILTERS
                if raw.get(k) is not None and (raw[k] != "" or k == "parent")}
    for flag in ("files_only", "unreadable", "errors"):
        if flag in q:
            q[flag] = str(q[flag]).lower() in ("1", "true", "yes", "on")
            if not q[flag]:
                del q[flag]
    q["depth"] = int(raw.get("depth") or 2)
    sort = raw.get("sort") or "size"
    q["sort"] = sort if sort in SORTS else "size"
    desc = raw.get("desc")
    q["desc"] = (q["sort"] in ("size", "mtime_ns")) if desc in (None, "") else \
        str(desc).lower() in ("1", "true", "yes", "on")
    q["offset"] = max(0, int(raw.get("offset") or 0))
    q["limit"] = min(MAX_LIMIT, max(1, int(raw.get("limit") or DEFAULT_LIMIT)))
    return q


# --- Python path ------------------------------------------------------
def is_unreadable(doc: dict[str, Any]) -> bool:
    """Same rule as aggregate.build_aggregates: errors and no size at all."""
    return bool(doc.get("errors")) and doc.get("size") is None


def parent_of(rel_path: str) -> str:
    return rel_path.rsplit("/", 1)[0] if "/" in rel_path else ""


def matches(doc: dict[str, Any], q: Query) -> bool:
    rel = doc.get("rel_path") or ""
    if "kind" in q and doc.get("kind") != q["kind"]:
        return False
    if q.get("files_only") and (doc.get("kind") in NON_FILE_KINDS or is_unreadable(doc)):
        return False
    if q.get("unreadable") and (doc.get("kind") in NON_FILE_KINDS or not is_unreadable(doc)):
        return False
    if q.get("errors") and not doc.get("errors"):
        return False
    if "suffix" in q and (doc.get("suffix") or "(none)") != q["suffix"]:
        return False
    if "mime" in q and (doc.get("mime") or doc.get("kind") or "unknown") != q["mime"]:
        return False
    if "dir" in q and (not rel or dir_key(rel, q["depth"]) != q["dir"]):
        return False
    if "parent" in q and (not rel or parent_of(rel) != q["parent"]):
        return False
    if "q" in q and q["q"].lower() not in rel.lower():
        return False
    return matches_search(doc, q)


def matches_search(doc: dict[str, Any], q: Query) -> bool:
    """The file-name search keys (filecat.search): names, exts, min_size, max_size,
    after, before, not_kinds, roots and path. A query without them matches everything here."""
    if "names" in q:
        from .search import name_matches
        name = doc.get("name")
        if not all(name_matches(name, g) for g in q["names"]):
            return False
    if "exts" in q and (doc.get("suffix") or "").lower() not in q["exts"]:
        return False
    size, mtime = doc.get("size"), doc.get("mtime_ns")
    if ("min_size" in q and (size is None or size < q["min_size"])) or \
            ("max_size" in q and (size is None or size > q["max_size"])):
        return False
    if ("after" in q and (mtime is None or mtime < q["after"])) or \
            ("before" in q and (mtime is None or mtime >= q["before"])):
        return False
    if "not_kinds" in q and doc.get("kind") in q["not_kinds"]:
        return False
    if "roots" in q and doc.get("root") not in q["roots"]:
        return False
    if "path" in q:
        rel = doc.get("rel_path") or ""
        if rel != q["path"] and not rel.startswith(q["path"] + "/"):
            return False
    return True


def _sort_key(sort: str) -> Callable[[dict[str, Any]], Any]:
    if sort in ("size", "mtime_ns"):
        return lambda d: d.get(sort) or 0
    return lambda d: d.get(sort) or ""


def query_documents(documents: Iterable[dict[str, Any]], q: Query) -> dict[str, Any]:
    """{"total": n, "bytes": sum of size, "rows": [documents of the page]}."""
    hits = [d for d in documents if matches(d, q)]
    hits.sort(key=lambda d: (d.get("rel_path") or "", d.get("root_id") or ""))
    hits.sort(key=_sort_key(q["sort"]), reverse=q["desc"])
    if "parent" in q:  # folders first, like a file manager; rollups after them
        hits.sort(key=lambda d: {"dir": 0, "rollup": 1}.get(d.get("kind"), 2))
    page = hits[q["offset"]:q["offset"] + q["limit"]]
    return {"total": len(hits), "bytes": sum(d.get("size") or 0 for d in hits), "rows": page}


def subtree_documents(documents: Iterable[dict[str, Any]], parent: str) -> list[dict[str, Any]]:
    """[{"name", "files", "bytes"}] per child folder of `parent`, counting
    the readable files anywhere beneath it; biggest first."""
    prefix = parent + "/" if parent else ""
    counts: dict[str, list[int]] = {}
    for doc in documents:
        rel = doc.get("rel_path") or ""
        if doc.get("kind") in NON_FILE_KINDS or is_unreadable(doc) or not rel.startswith(prefix):
            continue
        rest = rel[len(prefix):]
        if "/" not in rest:
            continue
        row = counts.setdefault(rest.split("/", 1)[0], [0, 0])
        row[0] += 1
        row[1] += doc.get("size") or 0
    return sorted(({"name": k, "files": f, "bytes": b} for k, (f, b) in counts.items()),
                  key=lambda r: (-r["bytes"], r["name"]))


def with_rollups(folders: list[dict[str, Any]], rollups: Iterable[dict[str, Any]],
                 parent: str) -> list[dict[str, Any]]:
    """`subtree` rows with what the rollups beneath `parent` add: each folder
    gains `rollup_bytes` / `rollup_files` (a folder's total is bytes +
    rollup_bytes), and a folder that holds nothing but rollups appears too."""
    prefix = parent + "/" if parent else ""
    by_name = {f["name"]: dict(f) for f in folders}
    for doc in rollups:
        rel = doc.get("rel_path") or ""
        if not rel.startswith(prefix) or "/" not in rel[len(prefix):]:
            continue        # directly in `parent`: listed beside the folders, not in one
        row = by_name.setdefault(rel[len(prefix):].split("/", 1)[0], {"name": rel[len(prefix):].split("/", 1)[0],
                                                                    "files": 0, "bytes": 0})
        row["rollup_bytes"] = row.get("rollup_bytes", 0) + (doc.get("size") or 0)
        row["rollup_files"] = row.get("rollup_files", 0) + (((doc.get("probe") or {}).get("rollup") or {})
                                                            .get("total_files", 0))
    return sorted(by_name.values(), key=lambda r: (-(r["bytes"] + r.get("rollup_bytes", 0)), r["name"]))


FACET_BY = ("ext", "root", "folder")


FOLDER_KINDS = ("dir", "rollup")     # a record that is itself a folder below `path` counts under its name


def folder_key(rel: str, path: str | None, kind: str | None = None) -> str:
    """The segment of rel_path just below `path` (the top segment with no path); "" for a file
    directly in that folder, or the folder's own record. A sub-folder's own record (a dir, or a
    rolled-up folder such as [CACHE]) counts under its name, like what is inside it."""
    rest = rel[len(path) + 1:] if path else rel
    cut = rest.find("/")
    if cut >= 0:
        return rest[:cut]
    return rest if kind in FOLDER_KINDS else ""


def facet_documents(documents: Iterable[dict[str, Any]], by: str,
                    path: str | None = None) -> dict[str, list[int]]:
    """{key: [count, bytes]} of search hits grouped by suffix ("" for none), root or the folder
    segment below `path` (folder_key)."""
    out: dict[str, list[int]] = {}
    for doc in documents:
        if by == "ext":
            key = doc.get("suffix") or ""
        elif by == "root":
            key = doc.get("root") or ""
        else:
            key = folder_key(doc.get("rel_path") or "", path, doc.get("kind"))
        row = out.setdefault(key, [0, 0])
        row[0] += 1
        row[1] += doc.get("size") or 0
    return out


def facet_result(groups: Iterable[tuple[str, int, int]], limit: int = 20) -> dict[str, Any]:
    """Backend.search_facets' answer from (key, count, bytes) groups: the top `limit` by count
    (then key), the rest folded into "other", and the total."""
    rows = sorted(((str(k), int(c), int(b)) for k, c, b in groups), key=lambda r: (-r[1], r[0]))
    limit = max(1, int(limit))
    keep, rest = rows[:limit], rows[limit:]
    return {"buckets": [{"key": k, "count": c, "bytes": b} for k, c, b in keep],
            "other": {"count": sum(r[1] for r in rest), "bytes": sum(r[2] for r in rest), "buckets": len(rest)},
            "total": {"count": sum(r[1] for r in rows), "bytes": sum(r[2] for r in rows)}}


def size_rows(documents: Iterable[dict[str, Any]], prefix: str) -> Iterator[tuple[str, int, str, str]]:
    """(rel_path, size, suffix, mime key) of each readable file beneath
    `prefix` ("" = the whole root): what Backend.sizes() returns. The mime
    key is the agg_mime one (mime, else kind, else "unknown")."""
    start = prefix + "/" if prefix else ""
    for doc in documents:
        rel = doc.get("rel_path") or ""
        if not rel or doc.get("kind") in NON_FILE_KINDS or is_unreadable(doc) or not rel.startswith(start):
            continue
        yield (rel, doc.get("size") or 0, doc.get("suffix") or "",
               doc.get("mime") or doc.get("kind") or "unknown")


# --- SQL path ---------------------------------------------------------
class Dialect:
    """How one SQL server spells the few functions the filters need.

    ph: parameter placeholder. substr(expr, start) -> SQL for the rest of
    expr from a 1-based position. left(expr, n) -> its first n characters.
    instr(expr, needle) -> SQL giving the 1-based position of needle in
    expr, 0 when absent. has_errors: SQL true for a record whose stored
    document has `errors`. byte_ranges: text compares byte by byte, so
    "starts with P/" can also be said as the index-friendly range
    P/ <= rel_path < P0 ('0' follows '/'); only sqlite's default BINARY
    collation guarantees that. collate: suffix that makes a text column sort
    by code point, as Python does, rather than by the server's default
    language-aware collation (which skips punctuation and folds case).
    nulls_high: the server sorts NULL above every value (Postgres), so
    ORDER BY must say NULLS FIRST/LAST to keep it lowest, as Python's
    missing-is-0 sort and the other servers do. exact: suffix for an exact text
    comparison where the default collation is not one (SQL Server's older
    collations give an emoji no weight, so 'x' = 'x🎉' and CHARINDEX skips it).
    """

    def __init__(self, ph: str, substr: Callable[[str, str], str], left: Callable[[str, str], str],
                 instr: Callable[[str, str], str], lower: str, has_errors: str,
                 byte_ranges: bool = False, collate: str = "", nulls_high: bool = False,
                 ilike: str | None = None, brackets: bool = False, utf16: bool = False,
                 exact: str = "") -> None:
        self.ph, self.substr, self.left, self.instr = ph, substr, left, instr
        self.lower, self.has_errors, self.byte_ranges = lower, has_errors, byte_ranges
        self.collate, self.nulls_high = collate, nulls_high
        # name search: the case-insensitive LIKE operator, when the server has a better one than
        # LOWER(col) LIKE LOWER(?); brackets: `[` is a LIKE wildcard there and gets escaped
        self.ilike, self.brackets = ilike, brackets
        self.utf16 = utf16      # positions count UTF-16 units: an emoji is two (SQL Server's default collations)
        self.exact = exact

    def length(self, text: str) -> int:
        """len(text) as this server counts it, for the positions of substr and instr."""
        return len(text.encode("utf-16-le", "surrogatepass")) // 2 if self.utf16 else len(text)

    def name_like(self, column: str) -> str:
        """SQL for `column` matching a LIKE pattern parameter, case-insensitively, escape `!`."""
        if self.ilike:
            return f"{column} {self.ilike} {self.ph} ESCAPE '!'"
        return f"{self.lower}({column}) LIKE {self.lower}({self.ph}) ESCAPE '!'"


SQLITE = Dialect("?", lambda e, p: f"substr({e}, {p})", lambda e, n: f"substr({e}, 1, {n})",
                 lambda e, n: f"instr({e}, {n})",
                 "lower", "json_extract(document, '$.errors') IS NOT NULL", byte_ranges=True,
                 ilike="LIKE")       # ASCII-insensitive already, and the one LIKE sqlite may optimise
POSTGRES = Dialect("%s", lambda e, p: f"substr({e}, {p})", lambda e, n: f"substr({e}, 1, {n})",
                   lambda e, n: f"strpos({e}, {n})", "lower", "document ? 'errors'",
                   collate=' COLLATE "C"', nulls_high=True, ilike="ILIKE")
MYSQL = Dialect("%s", lambda e, p: f"SUBSTRING({e}, {p})", lambda e, n: f"SUBSTRING({e}, 1, {n})",
                lambda e, n: f"LOCATE({n}, {e})",
                "LOWER", "JSON_CONTAINS_PATH(document, 'one', '$.errors')", collate=" COLLATE utf8mb4_bin")
_BIN2 = " COLLATE Latin1_General_BIN2"     # code points (non-SC: positions in UTF-16 units), case-sensitive
MSSQL = Dialect("?", lambda e, p: f"SUBSTRING({e}, {p}, 4000)", lambda e, n: f"SUBSTRING({e}, 1, {n})",
                lambda e, n: f"CHARINDEX({n}, {e}{_BIN2})",
                "LOWER", "JSON_QUERY(document, '$.errors') IS NOT NULL", collate=_BIN2,
                brackets=True, utf16=True, exact=_BIN2)


def sql_where(q: Query, d: Dialect, root_id_value: str | None,
              name_lc: bool = False) -> tuple[str, list[Any]]:
    """WHERE clause (with leading ' WHERE ', or '') and its parameters, over
    the `files` table columns every SQL backend shares. name_lc: the name_lc
    column is filled for every row, so name terms use it (and its index)."""
    ph = d.ph
    clauses: list[str] = []
    params: list[Any] = []

    def add(sql: str, *values: Any) -> None:
        clauses.append(sql)
        params.extend(values)

    def under(prefix: str) -> None:
        """rel_path starts with prefix + '/'. A plain comparison, not LIKE,
        so '_' and '%' in names need no escaping."""
        if d.byte_ranges:  # lets the (root_id, rel_path) index find the subtree
            add(f"rel_path >= {ph} AND rel_path < {ph}", prefix + "/", prefix + "0")
        add(f"{d.substr('rel_path', ph)} <> ''", d.length(prefix) + 2)  # something after the slash
        add(f"{d.instr('rel_path', ph)} = 1", prefix + "/")

    def no_slash_after(start: int) -> None:
        # '/' inline, not a parameter: LOCATE and CHARINDEX put the needle
        # first, which would hand the placeholders their values swapped
        slash = "'/'"
        add(f"{d.instr(d.substr('rel_path', ph), slash)} = 0", start)

    unreadable = f"(size IS NULL AND {d.has_errors})"
    if root_id_value is not None:
        add(f"root_id = {ph}", root_id_value)
    if "kind" in q:
        add(f"kind = {ph}", q["kind"])
    if q.get("files_only"):
        add(f"kind NOT IN ('dir', 'rollup') AND NOT {unreadable}")
    if q.get("unreadable"):
        add(f"kind NOT IN ('dir', 'rollup') AND {unreadable}")
    if q.get("errors"):
        add(d.has_errors)
    if "suffix" in q:
        if q["suffix"] == "(none)":
            add("(suffix IS NULL OR suffix = '')")
        else:
            add(f"suffix = {ph}", q["suffix"])
    if "mime" in q:
        add(f"COALESCE(NULLIF(mime, ''), kind, 'unknown') = {ph}", q["mime"])
    if "dir" in q:
        key, depth = q["dir"], q["depth"]
        if key == ".":
            add("rel_path <> ''")
            no_slash_after(1)
        else:
            under(key)
            if len(key.split("/")) < depth:  # a shallow key holds only direct children
                no_slash_after(d.length(key) + 2)
    if "parent" in q:
        if q["parent"] == "":
            add("rel_path <> ''")
            no_slash_after(1)
        else:
            under(q["parent"])
            no_slash_after(d.length(q["parent"]) + 2)
    if "q" in q:
        add(f"{d.instr(d.lower + '(rel_path)', d.lower + '(' + ph + ')')} > 0", q["q"])
    _search_where(q, d, add, name_lc)
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


def _search_where(q: Query, d: Dialect, add: Callable[..., None], name_lc: bool = False) -> None:
    """The file-name search keys of matches_search(), as SQL over the files columns."""
    from .search import like_of
    ph = d.ph
    for glob in q.get("names", ()):
        if name_lc:     # lower-cased pattern on the lower-cased column: a prefix LIKE uses the index
            add(f"name_lc LIKE {ph} ESCAPE '!'", like_of(glob.lower(), d.brackets))
        else:
            add(d.name_like("name"), like_of(glob, d.brackets))
    if "exts" in q:
        add(f"suffix IN ({', '.join([ph] * len(q['exts']))})", *q["exts"])
    for key, sql in (("min_size", "size >= "), ("max_size", "size <= "),
                     ("after", "mtime_ns >= "), ("before", "mtime_ns < ")):
        if key in q:
            add(f"{sql}{ph}", q[key])
    if "not_kinds" in q:
        add(f"(kind IS NULL OR kind NOT IN ({', '.join([ph] * len(q['not_kinds']))}))", *q["not_kinds"])
    if "roots" in q:
        from .record import root_id
        ids = [root_id(r) for r in q["roots"]]
        add(f"root_id IN ({', '.join([ph] * len(ids))})" if ids else "1 = 0", *ids)
    if "path" in q:     # the folder itself or anything below it; plain comparisons, so `%` and `_` are literal
        p = q["path"]
        if d.byte_ranges:
            add(f"(rel_path = {ph} OR (rel_path >= {ph} AND rel_path < {ph}))", p, p + "/", p + "0")
        else:
            add(f"(rel_path{d.exact} = {ph} OR {d.instr('rel_path', ph)} = 1)", p, p + "/")


def sql_facets(q: Query, by: str, d: Dialect, name_lc: bool = False) -> tuple[str, list[Any]]:
    """SELECT key, count, bytes grouped by `by` (ext, root or folder) over the search `q`: one
    GROUP BY. Positions are inlined, so only the WHERE takes parameters (SQL Server needs the
    SELECT and GROUP BY expressions to be the same text)."""
    where, params = sql_where(q, d, None, name_lc)
    if by == "ext":
        key = "COALESCE(suffix, '')"
    elif by == "root":
        key = "MAX(root)"
    else:
        rest = d.substr("rel_path", str(d.length(q["path"]) + 2 if q.get("path") else 1))
        cut = d.instr(rest, "'/'")
        key = (f"(CASE WHEN {cut} > 0 THEN {d.left(rest, f'{cut} - 1')} "
               f"WHEN kind IN ('dir', 'rollup') THEN {rest} ELSE '' END){d.collate}")
    group = "root_id" if by == "root" else key
    return (f"SELECT {key}, COUNT(*), COALESCE(SUM(size), 0) FROM files{where} GROUP BY {group}", params)


def sql_subtree(parent: str, d: Dialect, root_id_value: str) -> tuple[str, list[Any]]:
    """SELECT name, files, bytes for subtree_documents(), grouped in SQL.

    The child folder name is the text between parent + '/' and the next
    '/'; positions are computed here, so only the WHERE takes parameters.
    """
    q: Query = {"files_only": True, "depth": 1}
    if parent:  # a dir key as deep as parent itself covers everything beneath it
        q["dir"], q["depth"] = parent, len(parent.split("/"))
    where, params = sql_where(q, d, root_id_value)
    rest = d.substr("rel_path", str(d.length(parent) + 2 if parent else 1))
    cut = d.instr(rest, "'/'")
    # guarded so no server sees a negative length, whatever order it evaluates in
    name = d.left(rest, f"CASE WHEN {cut} > 0 THEN {cut} - 1 ELSE 0 END")
    sql = (f"SELECT {name}, COUNT(*), COALESCE(SUM(size), 0) FROM files{where} AND {cut} > 0 "
           f"GROUP BY {name}")
    return sql, params


def sql_sizes(prefix: str, d: Dialect, root_id_value: str) -> tuple[str, list[Any]]:
    """SELECT rel_path, size, suffix, mime key for size_rows(): only the
    columns, so the server never sends (or parses) the documents."""
    q: Query = {"files_only": True, "depth": 1}
    if prefix:
        q["dir"], q["depth"] = prefix, len(prefix.split("/"))
    where, params = sql_where(q, d, root_id_value)
    return (f"SELECT rel_path, COALESCE(size, 0), COALESCE(suffix, ''), "
            f"COALESCE(NULLIF(mime, ''), kind, 'unknown') FROM files{where}", params)


TEXT_SORTS = ("name", "rel_path", "kind", "suffix")


def many_roots(q: Query) -> bool:
    """Whether the rows may come from several roots, where rel_path alone does not order them."""
    return "root" not in q and len(q.get("roots", ("", ""))) > 1


def sql_order(q: Query, d: Dialect = SQLITE) -> str:
    """ORDER BY body (column names are from SORTS, never from the request)."""
    col = q["sort"] if q["sort"] in SORTS else "size"
    direction = "DESC" if q["desc"] else "ASC"
    collate = d.collate if col in TEXT_SORTS else ""
    nulls = (" NULLS LAST" if q["desc"] else " NULLS FIRST") if d.nulls_high else ""
    parts = [f"{col}{collate} {direction}{nulls}"]
    if col != "rel_path":  # SQL Server rejects a column listed twice
        parts.append(f"rel_path{d.collate} ASC")
    if many_roots(q):      # the same path in two roots: a fixed order, or pages repeat and skip rows
        parts.append("root_id ASC")
    if "parent" in q:
        parts.insert(0, "CASE WHEN kind = 'dir' THEN 0 WHEN kind = 'rollup' THEN 1 ELSE 2 END")
    return ", ".join(parts)
